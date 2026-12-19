use crate::{
    ConfigDraft, DeviceTerminal, Endpoint, LinkId, Locale, Medium, NodeId, Profile, Text,
    Workspace, egui, format_ipv4, link_state_label, parse_ipv4,
};
use netlab_packet_core::Action;
use std::{collections::VecDeque, net::Ipv4Addr};

const INPUT_LIMIT: usize = 272;
const HISTORY: usize = 80;

#[derive(Default)]
pub(crate) struct ComputerDesktop {
    tab: Tab,
    browser: crate::web::Browser,
    console: Option<ConsoleSession>,
    console_revision: u64,
    ipv4: ConfigDraft,
    gateway: ConfigDraft,
    input: String,
    history: VecDeque<String>,
    last_probe: Option<ProbeSnapshot>,
    dhcp_error: Option<(u64, crate::services::DhcpProblem)>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Ip,
    Prompt,
    Console,
    Browser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConsoleLink {
    cable: LinkId,
    target: NodeId,
}

struct ConsoleSession {
    link: ConsoleLink,
    terminal: DeviceTerminal,
}

fn console_link(workspace: &Workspace, pc: NodeId) -> Option<ConsoleLink> {
    let project = &workspace.topology;
    if project.node(pc)?.profile != Profile::Computer || project.powered(pc) != Some(true) {
        return None;
    }
    let (port, _) = Profile::Computer
        .ports()
        .iter()
        .enumerate()
        .find(|(_, medium)| **medium == Medium::Console)?;
    let local = Endpoint {
        node: pc,
        port: port as u16,
    };
    for (id, link) in project.links() {
        if link.medium != Medium::Console {
            continue;
        }
        let [a, b] = link.ends;
        let peer = if a == local {
            b
        } else if b == local {
            a
        } else {
            continue;
        };
        let node = project.node(peer.node)?;
        if !matches!(node.profile, Profile::Router | Profile::Switch)
            || node.profile.ports().get(peer.port as usize) != Some(&Medium::Console)
            || project.connected_state(link, local) != Some(netlab_topology::LinkState::Up)
        {
            return None;
        }
        return Some(ConsoleLink {
            cable: id,
            target: peer.node,
        });
    }
    None
}

struct ProbeSnapshot {
    revision: u64,
    neighbor: Option<(Ipv4Addr, [u8; 6])>,
}

fn word(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if matches!(locale, Locale::Ru) { ru } else { en }
}

pub(crate) fn show_ip_config(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    id: NodeId,
    draft: &mut ConfigDraft,
    gateway: &mut ConfigDraft,
    locale: Locale,
) {
    draft.update(format_ipv4(workspace.topology.host_ipv4(id, false)));
    ui.label(locale.get(Text::HostAddress));
    if ui
        .horizontal(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut draft.input)
                        .desired_width(140.0)
                        .char_limit(24),
                )
                .changed()
            {
                draft.invalid = false;
            }
            ui.button(locale.get(Text::HostApply)).clicked()
        })
        .inner
    {
        draft.invalid = set_ip(workspace, id, &draft.input).is_err();
        if !draft.invalid {
            let model = format_ipv4(workspace.topology.host_ipv4(id, false));
            draft.input.clone_from(&model);
            draft.model = model;
        }
    }
    if draft.invalid {
        ui.colored_label(ui.visuals().error_fg_color, locale.get(Text::HostInvalid));
    }
    let topology = &workspace.topology;
    gateway.update(
        topology
            .host_gateway(id, false)
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
    );
    if !topology.dhcp_client(id, false) && gateway.show(ui, locale, Text::HostGateway, 15) {
        let input = gateway.input.trim();
        let value = if input.is_empty() {
            Ok(None)
        } else {
            input.parse::<Ipv4Addr>().map(Some)
        };
        let previous = workspace.topology.clone();
        gateway.invalid = value
            .map_err(|_| ())
            .and_then(|value| {
                workspace
                    .topology
                    .set_running_host_gateway(id, value)
                    .map_err(|_| ())
            })
            .is_err();
        if !gateway.invalid {
            workspace.record_if_changed(previous);
        }
    }
}

fn set_ip(workspace: &mut Workspace, id: NodeId, input: &str) -> Result<(), ()> {
    let value = parse_ipv4(input)?;
    let previous = workspace.topology.clone();
    workspace
        .topology
        .set_running_host_ipv4(id, value)
        .map_err(|_| ())?;
    workspace.record_if_changed(previous);
    Ok(())
}

impl ComputerDesktop {
    pub(crate) fn sync_console(&mut self, workspace: &Workspace, pc: NodeId) {
        if self.console_revision == workspace.revision {
            return;
        }
        self.console_revision = workspace.revision;
        if let Some(session) = &self.console
            && Some(session.link) != console_link(workspace, pc)
        {
            self.console = None;
        }
    }

    fn console_ui(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let Some(link) = console_link(workspace, id) else {
            self.console = None;
            ui.label(word(locale,
                "No console connection. Connect this PC to a powered router or switch with a console cable.",
                "Нет консольного соединения. Подключите ПК консольным кабелем к включённому роутеру или коммутатору.",
            ));
            return;
        };
        if !self
            .console
            .as_ref()
            .is_some_and(|session| session.link == link)
        {
            self.console = Some(ConsoleSession {
                link,
                terminal: DeviceTerminal::default(),
            });
        }
        self.console_revision = workspace.revision;
        if let Some(session) = &mut self.console {
            let name = workspace
                .topology
                .node(link.target)
                .map_or("", |node| &node.name);
            ui.label(format!(
                "{}: {name}",
                word(locale, "Console cable", "Консольный кабель")
            ));
            session
                .terminal
                .prompt_ui(ui, workspace, link.target, locale);
        }
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) -> bool {
        let tr = |en, ru| word(locale, en, ru);
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut self.tab,
                Tab::Ip,
                tr("IP Configuration", "Настройка IP"),
            );
            ui.selectable_value(
                &mut self.tab,
                Tab::Prompt,
                tr("Command Prompt", "Командная строка"),
            );
            ui.selectable_value(&mut self.tab, Tab::Console, tr("Console", "Консоль"));
            ui.selectable_value(&mut self.tab, Tab::Browser, tr("Web Browser", "Браузер"));
            close = ui.button(locale.get(Text::Close)).clicked();
        });
        ui.separator();
        if self.tab == Tab::Browser {
            self.browser.show(ui, workspace, id, locale);
            return close;
        }
        if self.tab == Tab::Console {
            self.console_ui(ui, workspace, id, locale);
            return close;
        }
        if self.tab == Tab::Ip {
            let previous = workspace.topology.dhcp_client(id, false);
            let mut auto = previous;
            ui.horizontal(|ui| {
                ui.selectable_value(&mut auto, false, tr("Static IPv4", "Статический IPv4"));
                ui.selectable_value(
                    &mut auto,
                    true,
                    tr("Automatic (DHCP)", "Автоматически (DHCP)"),
                );
            });
            if auto != previous {
                workspace.auto_ipv4(id, auto);
                self.dhcp_error = None;
            }
            if auto {
                if ui
                    .button(tr("Request IPv4 address", "Запросить IPv4-адрес"))
                    .clicked()
                {
                    self.dhcp_error = workspace
                        .acquire_ipv4(id)
                        .err()
                        .map(|error| (workspace.revision, error));
                }
                if let Some(address) = workspace.dhcp_address(id) {
                    ui.label(format!(
                        "IPv4: {}/{}",
                        address.lease.address, address.prefix
                    ));
                    if let Some(router) = address.router {
                        ui.label(format!("{}: {router}", tr("Gateway", "Шлюз")));
                    }
                    if let Some(dns) = address.dns {
                        ui.label(format!("DNS: {dns}"));
                    }
                } else {
                    ui.label(tr("No active lease", "Нет активной аренды"));
                }
                if let Some((revision, problem)) = self.dhcp_error
                    && revision == workspace.revision
                {
                    ui.colored_label(ui.visuals().error_fg_color, problem.message(locale));
                }
                ui.weak(tr(
                    "Configure all clients first. Project edits clear active leases.",
                    "Сначала настройте все ПК. Изменения проекта сбрасывают активные аренды.",
                ));
            } else {
                show_ip_config(ui, workspace, id, &mut self.ipv4, &mut self.gateway, locale);
            }
            if let Some(state) = workspace
                .topology
                .link_state(Endpoint { node: id, port: 0 })
            {
                ui.label(locale.get(link_state_label(state)));
            }
            return close;
        }
        ui.weak(tr(
            "Virtual network only. Type help for supported commands.",
            "Только виртуальная сеть. Список команд: help.",
        ));
        egui::ScrollArea::vertical()
            .id_salt(("pc-command-log", id.get()))
            .max_height((ui.available_height() - 70.0).max(85.0))
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &self.history {
                    ui.monospace(line);
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            ui.monospace("PC>");
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text(locale.get(Text::TerminalInput))
                    .desired_width(240.0)
                    .char_limit(INPUT_LIMIT + 1),
            );
            let enter =
                field.lost_focus() && ui.input(|events| events.key_pressed(egui::Key::Enter));
            if ui.button(locale.get(Text::TerminalRun)).clicked() || enter {
                let input = std::mem::take(&mut self.input);
                if !input.trim().is_empty() {
                    let displayed: String = input.chars().take(INPUT_LIMIT + 1).collect();
                    self.append(format!("PC> {displayed}"));
                    for line in self.command(workspace, id, &input, locale) {
                        self.append(line);
                    }
                }
                field.request_focus();
            }
        });
        close
    }

    fn append(&mut self, line: String) {
        if self.history.len() >= HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(line);
    }

    fn command(
        &mut self,
        workspace: &mut Workspace,
        id: NodeId,
        input: &str,
        locale: Locale,
    ) -> Vec<String> {
        let tr = |en, ru| word(locale, en, ru);
        let one = |text: &'static str| vec![text.into()];
        if input.len() > INPUT_LIMIT || input.chars().any(|c| c.is_control() && c != '\t') {
            return one(tr(
                "Invalid or too long command.",
                "Команда недопустима или слишком длинная.",
            ));
        }
        let project = &workspace.topology;
        if !project
            .node(id)
            .is_some_and(|node| node.profile == Profile::Computer)
            || project.powered(id) != Some(true)
        {
            return one(tr(
                "Virtual computer is not powered on.",
                "Виртуальный ПК выключен.",
            ));
        }
        if self
            .last_probe
            .as_ref()
            .is_some_and(|probe| probe.revision != workspace.revision)
        {
            self.last_probe = None;
        }
        let lower = input.to_ascii_lowercase();
        let args: Vec<_> = lower.split_ascii_whitespace().collect();
        match args.as_slice() {
            ["help"] => one(
                "ipconfig · ipconfig /all · ipconfig /renew · ipconfig /release · ping <IPv4|hostname> · tracert <IPv4> · arp -a · nslookup <hostname>",
            ),
            ["ipconfig", mode @ ("/renew" | "/release")] => {
                if !project.dhcp_client(id, false) {
                    return one(tr(
                        "Switch IPv4 to Automatic (DHCP) first.",
                        "Сначала включите автоматический IPv4 (DHCP).",
                    ));
                }
                self.last_probe = None;
                if *mode == "/renew" {
                    match workspace.renew_ipv4(id) {
                        Ok(report) => report.address.map_or_else(Vec::new, |address| {
                            vec![format!(
                                "IPv4: {}/{} (DHCP)",
                                address.lease.address, address.prefix
                            )]
                        }),
                        Err(problem) => vec![problem.message(locale)],
                    }
                } else {
                    match workspace.release_ipv4(id) {
                        Ok(true) => one(tr("DHCP lease released.", "Аренда DHCP освобождена.")),
                        Ok(false) => one(tr(
                            "Local address cleared. The DHCP server did not receive RELEASE.",
                            "Локальный адрес очищен. Сервер DHCP не получил RELEASE.",
                        )),
                        Err(problem) => vec![problem.message(locale)],
                    }
                }
            }
            ["ipconfig"] | ["ipconfig", "/all"] => {
                let configured = workspace
                    .dhcp_address(id)
                    .map(|ip| format!("{}/{} (DHCP)", ip.lease.address, ip.prefix))
                    .or_else(|| {
                        project
                            .host_ipv4(id, false)
                            .map(|ip| format!("{}/{}", ip.address(), ip.prefix()))
                    })
                    .unwrap_or_else(|| tr("not configured", "не настроен").into());
                let mut lines = vec![format!("IPv4: {configured}")];
                if args.len() == 2 {
                    let saved = project
                        .host_ipv4(id, true)
                        .map(|ip| format!("{}/{}", ip.address(), ip.prefix()))
                        .unwrap_or_else(|| tr("not configured", "не настроен").into());
                    lines.push(format!("{}: {saved}", tr("Saved IPv4", "Сохранённый IPv4")));
                    if let Some(state) = project.link_state(Endpoint { node: id, port: 0 }) {
                        lines.push(format!("Ethernet: {}", locale.get(link_state_label(state))));
                    }
                }
                lines
            }
            ["tracert", target] => {
                let Ok(target) = target.parse::<Ipv4Addr>() else {
                    return one(tr("Invalid IPv4 address.", "Некорректный IPv4-адрес."));
                };
                let limit = std::num::NonZeroU16::new(30).unwrap();
                let dhcp = workspace
                    .dhcp
                    .as_ref()
                    .filter(|(rev, _)| *rev == workspace.revision)
                    .map(|(_, service)| service);
                let result = if let Some(rip) = &workspace.rip {
                    rip.trace_with_dhcp(id, target, limit, dhcp)
                } else if let Some(runtime) = dhcp {
                    runtime.trace_route(Endpoint { node: id, port: 0 }, target, limit)
                } else {
                    netlab_packet_core::project_trace_route(project, id, target, limit)
                };
                match result {
                    Ok(hops) => {
                        use netlab_packet_core::TraceOutcome;
                        hops.into_iter()
                            .map(|hop| {
                                let ttl = hop.ttl;
                                match hop.outcome {
                                    TraceOutcome::ExpiredAt(ip) => format!("{ttl:>2}  {ip}"),
                                    TraceOutcome::Reached { address, rtt } => format!(
                                        "{ttl:>2}  {address}  {}: {} t",
                                        tr("destination", "назначение"),
                                        rtt.0
                                    ),
                                    TraceOutcome::NoResponse => format!("{ttl:>2}  *"),
                                }
                            })
                            .collect()
                    }
                    Err(error) => vec![format!(
                        "{}: {error:?}",
                        tr(
                            "Virtual trace unavailable",
                            "Виртуальная трассировка недоступна"
                        )
                    )],
                }
            }
            ["ping", target] => {
                use netlab_packet_core::dns::{Error, Name, Outcome};
                self.last_probe = None;
                let ip = match target.parse::<Ipv4Addr>() {
                    Ok(ip) => ip,
                    Err(_) => {
                        let Some(name) = Name::parse(target) else {
                            return one(tr(
                                "Invalid IPv4 address or hostname.",
                                "Некорректный IPv4 или имя узла.",
                            ));
                        };
                        match workspace.lookup_dns(id, &name) {
                            Ok(Outcome::Address(record)) => record.address,
                            Ok(Outcome::NxDomain) => {
                                return vec![format!("NXDOMAIN: {}", name.as_str())];
                            }
                            Ok(Outcome::Timeout) => {
                                return one(tr(
                                    "Virtual DNS request timed out.",
                                    "Время ожидания виртуального DNS истекло.",
                                ));
                            }
                            Err(Error::NoLease | Error::NoDnsOption) => {
                                return one(tr(
                                    "Acquire a DHCP address with a DNS server first.",
                                    "Сначала получите адрес с DNS-сервером через DHCP.",
                                ));
                            }
                            Err(_) => {
                                return one(tr(
                                    "Virtual DNS is unavailable.",
                                    "Виртуальный DNS недоступен.",
                                ));
                            }
                        }
                    }
                };
                let dhcp = workspace
                    .dhcp
                    .as_ref()
                    .filter(|(rev, _)| *rev == workspace.revision)
                    .map(|(_, service)| service);
                let result = if let Some(rip) = &workspace.rip {
                    rip.echo_with_dhcp(id, ip, dhcp)
                } else if let Some(runtime) = dhcp {
                    runtime.echo(Endpoint { node: id, port: 0 }, ip)
                } else {
                    netlab_packet_core::project_echo(project, id, ip)
                };
                match result {
                    Ok(report) => {
                        self.last_probe = Some(ProbeSnapshot {
                            revision: workspace.revision,
                            neighbor: report.neighbor,
                        });
                        if let Some(rtt) = report.rtt {
                            vec![format!(
                                "{} {ip}: {} {}",
                                tr("Reply from", "Ответ от"),
                                rtt.0,
                                tr("virtual ticks", "вирт. такта")
                            )]
                        } else {
                            let drop =
                                report
                                    .trace
                                    .iter()
                                    .rev()
                                    .find_map(|event| match event.action {
                                        Action::Dropped { reason, .. } => Some(reason),
                                        _ => None,
                                    });
                            let label = tr("No virtual reply", "Нет ответа в виртуальной сети");
                            vec![drop.map_or_else(
                                || label.into(),
                                |reason| format!("{label}: {reason:?}"),
                            )]
                        }
                    }
                    Err(error) => vec![format!(
                        "{}: {error:?}",
                        tr("Virtual ping unavailable", "Виртуальный ping недоступен")
                    )],
                }
            }
            ["arp", "-a"] => {
                if let Some((address, mac)) =
                    self.last_probe.as_ref().and_then(|probe| probe.neighbor)
                {
                    let address_type = tr("Last virtual probe", "Последняя виртуальная проверка");
                    let [a, b, c, d, e, f] = mac;
                    vec![format!(
                        "{address_type}: {address}  {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"
                    )]
                } else {
                    one(tr(
                        "No ARP entry from the last virtual probe.",
                        "Нет записи ARP из последней виртуальной проверки.",
                    ))
                }
            }
            ["nslookup", input] => {
                use netlab_packet_core::dns::{Error, Name, Outcome};
                let Some(name) = Name::parse(input) else {
                    return one(tr("Invalid DNS hostname.", "Недопустимое имя для DNS."));
                };
                match workspace.lookup_dns(id, &name) {
                    Ok(Outcome::Address(record)) => vec![format!(
                        "{}: {} · TTL {}",
                        name.as_str(),
                        record.address,
                        record.ttl,
                    )],
                    Ok(Outcome::NxDomain) => vec![format!("NXDOMAIN: {}", name.as_str())],
                    Ok(Outcome::Timeout) => one(tr(
                        "Virtual DNS request timed out.",
                        "Время ожидания виртуального DNS истекло.",
                    )),
                    Err(Error::NoLease | Error::NoDnsOption) => one(tr(
                        "Acquire a DHCP address with a DNS server first.",
                        "Сначала получите адрес с DNS-сервером через DHCP.",
                    )),
                    Err(Error::UnknownDnsServer) => one(tr(
                        "No virtual server has the DNS IPv4 from DHCP.",
                        "DNS-адрес из DHCP не принадлежит виртуальному серверу.",
                    )),
                    Err(_) => one(tr(
                        "Virtual DNS is unavailable.",
                        "Виртуальный DNS недоступен.",
                    )),
                }
            }
            ["tracert", ..] => one(tr(
                "This command needs a virtual protocol not available yet.",
                "Протокол для этой команды пока не реализован.",
            )),
            _ => one(tr(
                "Unknown virtual command. Type help.",
                "Неизвестная виртуальная команда. Введите help.",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Command, Medium};

    #[test]
    fn console_requires_cable_and_power_and_owns_its_session() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        let pc = workspace.selected.unwrap();
        assert!(workspace.add(crate::Kind::Router));
        let router = workspace.selected.unwrap();
        assert!(workspace.change(Command::Connect {
            a: Endpoint { node: pc, port: 0 },
            b: Endpoint {
                node: router,
                port: 0
            },
            cable: Some(Medium::Copper),
        }));
        assert_eq!(console_link(&workspace, pc), None);
        let connect = || Command::Connect {
            a: Endpoint { node: pc, port: 1 },
            b: Endpoint {
                node: router,
                port: 4,
            },
            cable: Some(Medium::Console),
        };
        assert!(workspace.change(connect()));
        let link = console_link(&workspace, pc).unwrap();
        assert_eq!(link.target, router);
        assert!(console_link(&workspace, router).is_none());
        let direct = DeviceTerminal::default();
        let mut computer = ComputerDesktop {
            console: Some(ConsoleSession {
                link,
                terminal: DeviceTerminal::default(),
            }),
            console_revision: workspace.revision,
            ..ComputerDesktop::default()
        };
        let term = &mut computer.console.as_mut().unwrap().terminal;
        for line in ["enable", "configure terminal", "hostname Console-R"] {
            term.input = line.into();
            term.execute(&mut workspace, router, Locale::En);
        }
        computer.sync_console(&workspace, pc);
        assert!(computer.console.is_some());
        assert_eq!(direct.session.mode(), netlab_device_cli::Mode::User);
        assert_eq!(
            workspace.topology.device_hostname(router, false),
            Some("Console-R")
        );

        let previous = workspace.topology.clone();
        workspace.topology.set_power(router, false).unwrap();
        workspace.record_if_changed(previous);
        computer.sync_console(&workspace, pc);
        assert!(computer.console.is_none());
        assert_eq!(console_link(&workspace, pc), None);
        assert!(workspace.history(false));
        assert_eq!(console_link(&workspace, pc), Some(link));
        assert!(workspace.change(Command::Disconnect(link.cable)));
        assert_eq!(console_link(&workspace, pc), None);
        assert!(workspace.change(connect()));
        assert_ne!(console_link(&workspace, pc), Some(link));
    }

    #[test]
    fn nslookup_uses_only_the_configured_virtual_dns_service() {
        use netlab_topology::{DhcpPool, DnsConfig, DnsName, DnsRecord};
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Server));
        let server = ws.selected.unwrap();
        let endpoint = |node| Endpoint { node, port: 0 };
        assert!(ws.change(Command::Connect {
            a: endpoint(pc),
            b: endpoint(server),
            cable: Some(Medium::Copper),
        }));
        set_ip(&mut ws, server, "192.168.10.2/24").unwrap();
        assert!(ws.auto_ipv4(pc, true));
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        let before = ws.topology.clone();
        let pool = DhcpPool::new(ip(10), 24, 2, None, Some(ip(2)), &[]).unwrap();
        ws.topology
            .set_running_dhcp_pool(endpoint(server), Some(pool))
            .unwrap();
        let mut config = DnsConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(config.zone.put(
            DnsName::parse("lab.example").unwrap(),
            DnsRecord {
                address: ip(2),
                ttl: 30
            }
        ));
        ws.topology
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        ws.record_if_changed(before);
        let mut view = ComputerDesktop::default();
        assert!(
            view.command(&mut ws, pc, "nslookup lab.example", Locale::En)[0]
                .contains("Acquire a DHCP")
        );
        ws.acquire_ipv4(pc).unwrap();
        let revision = ws.revision;
        assert_eq!(
            view.command(&mut ws, pc, "nslookup LAB.example.", Locale::En),
            ["lab.example: 192.168.10.2 · TTL 30"]
        );
        assert!(
            view.command(&mut ws, pc, "ping lab.example", Locale::En)[0]
                .starts_with("Reply from 192.168.10.2")
        );
        assert_eq!(
            view.command(&mut ws, pc, "nslookup unknown.example", Locale::En),
            ["NXDOMAIN: unknown.example"]
        );
        assert!(
            view.command(&mut ws, pc, "nslookup https://lab.example", Locale::En)[0]
                .contains("Invalid")
        );
        assert_eq!(ws.revision, revision);
        let before = ws.topology.clone();
        config.enabled = false;
        ws.topology
            .set_running_dns_config(server, Some(config))
            .unwrap();
        ws.record_if_changed(before);
        ws.acquire_ipv4(pc).unwrap();
        assert!(
            view.command(&mut ws, pc, "nslookup lab.example", Locale::En)[0].contains("timed out")
        );
    }

    #[test]
    fn pc_commands_renew_and_release_without_editing_saved_configuration() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Server));
        let server = ws.selected.unwrap();
        let endpoint = |node| Endpoint { node, port: 0 };
        assert!(ws.change(Command::Connect {
            a: endpoint(pc),
            b: endpoint(server),
            cable: Some(Medium::Copper)
        }));
        set_ip(&mut ws, server, "192.168.10.2/24").unwrap();
        let pool =
            netlab_topology::DhcpPool::new(Ipv4Addr::new(192, 168, 10, 10), 24, 1, None, None, &[])
                .unwrap();
        ws.topology
            .set_running_dhcp_pool(endpoint(server), Some(pool))
            .unwrap();
        let mut view = ComputerDesktop::default();
        assert!(view.command(&mut ws, pc, "ipconfig /renew", Locale::En)[0].contains("Automatic"));
        assert!(ws.auto_ipv4(pc, true));
        let revision = ws.revision;
        assert!(
            view.command(&mut ws, pc, "ipconfig /release", Locale::En)[0].contains("No active")
        );
        let expected = ["IPv4: 192.168.10.10/24 (DHCP)"];
        assert_eq!(
            view.command(&mut ws, pc, "ipconfig /renew", Locale::En),
            expected
        );
        let first = ws.dhcp_address(pc).unwrap();
        assert_eq!(
            view.command(&mut ws, pc, "ipconfig /renew", Locale::En),
            expected
        );
        assert!(ws.dhcp_address(pc).unwrap().lease.expires > first.lease.expires);
        assert_eq!(
            view.command(&mut ws, pc, "ipconfig /release", Locale::En),
            ["DHCP lease released."]
        );
        assert!(ws.dhcp_address(pc).is_none());
        assert_eq!(
            view.command(&mut ws, pc, "ipconfig /renew", Locale::En),
            expected
        );
        assert!(ws.topology.host_ipv4(pc, false).is_none());
        assert_eq!(ws.revision, revision);
    }

    #[test]
    fn pc_commands_use_real_virtual_echo_and_invalidate_arp_after_edit() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        let a = workspace.selected.unwrap();
        assert!(workspace.add(crate::Kind::Pc));
        let b = workspace.selected.unwrap();
        let ends = [Endpoint { node: a, port: 0 }, Endpoint { node: b, port: 0 }];
        assert!(workspace.change(Command::Connect {
            a: ends[0],
            b: ends[1],
            cable: Some(Medium::Copper)
        }));
        set_ip(&mut workspace, a, "10.1.2.3/24").unwrap();
        set_ip(&mut workspace, b, "10.1.2.4/24").unwrap();
        let mut pc = ComputerDesktop::default();
        assert_eq!(
            pc.command(&mut workspace, a, "IPCONFIG", Locale::En),
            ["IPv4: 10.1.2.3/24"]
        );
        let history_before = workspace.undo.len();
        assert!(
            pc.command(&mut workspace, a, "ping 10.1.2.4", Locale::En)[0]
                .starts_with("Reply from 10.1.2.4")
        );
        assert!(pc.command(&mut workspace, a, "arp -a", Locale::En)[0].contains("10.1.2.4"));
        assert_eq!(workspace.undo.len(), history_before);
        assert!(
            pc.command(&mut workspace, a, "ping example.com", Locale::En)[0]
                .starts_with("Acquire a DHCP")
        );
        assert!(
            pc.command(&mut workspace, a, "nslookup example.com", Locale::En)[0]
                .contains("Acquire a DHCP address")
        );
        assert!(pc.command(&mut workspace, a, "open file", Locale::En)[0].starts_with("Unknown"));
        let previous = workspace.topology.clone();
        workspace.topology.set_running_port(ends[1], false).unwrap();
        workspace.record_if_changed(previous);
        assert!(pc.command(&mut workspace, a, "arp -a", Locale::En)[0].starts_with("No ARP"));
        assert!(
            pc.command(&mut workspace, a, "ping 10.1.2.4", Locale::En)[0]
                .starts_with("No virtual reply")
        );
        assert!(workspace.history(false));
        assert!(pc.command(&mut workspace, a, "ping 10.1.2.4", Locale::En)[0].starts_with("Reply"));
        let other = ComputerDesktop::default();
        assert!(other.last_probe.is_none());
    }
}
