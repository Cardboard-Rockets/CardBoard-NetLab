use crate::{
    ConfigDraft, DeviceTerminal, Endpoint, LinkId, Locale, Medium, NodeId, Profile, Text,
    Workspace, egui, format_ipv4, link_state_label, parse_ipv4,
};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::Action;
use netlab_topology::ipv6::{
    Address as AddressV6, Discovery, HostGateway as GatewayV6, Interface as InterfaceV6,
};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, Ipv6Addr},
};

mod command_options;
mod dns_prompt;

const INPUT_LIMIT: usize = 320;
const HISTORY: usize = 80;

#[derive(Default)]
pub(crate) struct ComputerDesktop {
    tab: Tab,
    browser: crate::web::Browser,
    tftp: crate::tftp_client_ui::ClientEditor,
    ftp: crate::ftp_client_ui::Editor,
    mail: crate::mail_client_ui::Editor,
    snmp: crate::snmp_client_ui::Editor,
    aaa: crate::aaa_client_ui::Editor,
    remote_console: crate::remote_console_ui::Editor,
    files: crate::device_files_ui::Editor,
    ntp: crate::ntp_client_ui::ClientEditor,
    syslog: crate::syslog_client_ui::Editor,
    dns_cache: dns_prompt::ResolverCache,
    console: Option<ConsoleSession>,
    console_revision: u64,
    ipv4: ConfigDraft,
    gateway: ConfigDraft,
    dns: ConfigDraft,
    ipv6: Ipv6Draft,
    input: String,
    history: VecDeque<String>,
    line_editor: crate::terminal_ui::LineEditor,
    continuous_ping: Option<(String, std::time::Instant)>,
    continuous_stats: PingStats,
    last_ping_measurement: Option<Option<netlab_simulation_core::Tick>>,
    last_probe: Option<ProbeSnapshot>,
    dhcp_error: Option<(u64, crate::services::DhcpProblem)>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Home,
    Ip,
    Prompt,
    Console,
    RemoteConsole,
    Browser,
    Tftp,
    Ftp,
    Ntp,
    Syslog,
    Mail,
    Snmp,
    Aaa,
    Files,
    Phone,
    Wireless,
}

impl Tab {
    fn caption(self, locale: Locale) -> &'static str {
        let tr = |en, ru| word(locale, en, ru);
        match self {
            Self::Home => tr("Desktop", "Рабочий стол"),
            Self::Ip => tr("IP Configuration", "Настройка IP"),
            Self::Prompt => tr("Command Prompt", "Командная строка"),
            Self::Console => tr("Terminal", "Терминал"),
            Self::RemoteConsole => tr("Remote console", "Удалённая консоль"),
            Self::Browser => tr("Web Browser", "Браузер"),
            Self::Tftp => "TFTP",
            Self::Ftp => "FTP",
            Self::Ntp => "NTP",
            Self::Syslog => "Syslog",
            Self::Mail => tr("Mail", "Почта"),
            Self::Snmp => "SNMP",
            Self::Aaa => "AAA",
            Self::Files => tr("Files", "Файлы"),
            Self::Phone => tr("IP Communicator", "IP-телефон"),
            Self::Wireless => tr("Wireless", "Wi-Fi"),
        }
    }

    fn icon(self) -> crate::desktop_icons::Icon {
        use crate::desktop_icons::Icon;
        match self {
            Self::Home | Self::Files => Icon::Files,
            Self::Ip => Icon::Network,
            Self::Prompt => Icon::Prompt,
            Self::Console | Self::RemoteConsole => Icon::Console,
            Self::Browser => Icon::Browser,
            Self::Tftp | Self::Ftp => Icon::Transfer,
            Self::Ntp => Icon::Clock,
            Self::Syslog => Icon::Log,
            Self::Mail => Icon::Mail,
            Self::Snmp => Icon::Monitor,
            Self::Aaa => Icon::Lock,
            Self::Phone => Icon::Phone,
            Self::Wireless => Icon::Wireless,
        }
    }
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
    let (port, _) = project
        .node(pc)?
        .ports()
        .iter()
        .find(|(_, descriptor)| descriptor.medium == Medium::Console)?;
    let local = Endpoint { node: pc, port };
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
            || node
                .port(peer.port)
                .is_none_or(|port| port.medium != Medium::Console)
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
    wireless_revision: u64,
    neighbor: Option<(Ipv4Addr, [u8; 6])>,
}

fn word(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if matches!(locale, Locale::Ru) { ru } else { en }
}

pub(super) fn show_dns_config(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    id: NodeId,
    draft: &mut ConfigDraft,
    locale: Locale,
) {
    draft.update(
        workspace
            .topology
            .host_dns(id, false)
            .map_or_else(String::new, |ip| ip.to_string()),
    );
    ui.label(word(locale, "DNS server (IPv4)", "DNS-сервер (IPv4)"));
    let apply = ui
        .horizontal(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut draft.input)
                        .desired_width(140.0)
                        .char_limit(15),
                )
                .changed()
            {
                draft.invalid = false;
            }
            ui.button(locale.get(Text::HostApply)).clicked()
        })
        .inner;
    if apply {
        let input = draft.input.trim();
        let desired = if input.is_empty() {
            Ok(None)
        } else {
            input.parse::<Ipv4Addr>().map(Some).map_err(|_| ())
        };
        let before = workspace.topology.clone();
        draft.invalid = desired
            .and_then(|desired| {
                workspace
                    .gui_console()
                    .cli_set_running_host_dns(id, desired)
                    .map_err(|_| ())
            })
            .is_err();
        if !draft.invalid {
            workspace.record_if_changed(before);
            let saved = workspace
                .topology
                .host_dns(id, false)
                .map_or_else(String::new, |ip| ip.to_string());
            draft.input.clone_from(&saved);
            draft.model = saved;
        }
    }
    if draft.invalid {
        ui.colored_label(
            ui.visuals().error_fg_color,
            word(
                locale,
                "Enter a valid virtual DNS IPv4 address, or leave blank.",
                "Введите корректный IPv4 виртуального DNS-сервера или оставьте поле пустым.",
            ),
        );
    }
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
            let response = ui.add(
                egui::TextEdit::singleline(&mut draft.input)
                    .desired_width(140.0)
                    .char_limit(24),
            );
            if response.changed() {
                draft.invalid = false;
            }
            if response.lost_focus() {
                crate::autofill_ipv4_prefix(&mut draft.input);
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
                    .gui_console()
                    .cli_set_running_host_gateway(id, value)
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
        .gui_console()
        .cli_set_running_host_ipv4(id, value)
        .map_err(|_| ())?;
    workspace.record_if_changed(previous);
    Ok(())
}

#[derive(Default)]
pub(crate) struct Ipv6Draft {
    endpoint: Option<Endpoint>,
    model: (Option<InterfaceV6>, Option<GatewayV6>, bool),
    automatic: bool,
    observation_problem: Option<(u64, crate::ipv6_host::Problem)>,
    dhcpv6_dns: crate::dhcpv6_ui::Client,
    unicast: String,
    link_local: String,
    gateway: String,
    invalid_apply: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Ipv6ConfigError {
    Unicast,
    LinkLocal,
    Gateway,
    Apply,
}

impl Ipv6Draft {
    fn reset(&mut self, endpoint: Endpoint, model: (Option<InterfaceV6>, Option<GatewayV6>, bool)) {
        self.endpoint = Some(endpoint);
        self.model = model;
        self.automatic = model.2;
        self.observation_problem = None;
        self.unicast = format_ipv6(model.0.and_then(InterfaceV6::unicast));
        self.link_local = format_ipv6(model.0.and_then(InterfaceV6::link_local));
        self.gateway = format_gateway_ipv6(model.1);
        self.invalid_apply = false;
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| word(locale, en, ru);
        let port = Endpoint { node: id, port: 0 };
        let current = (
            workspace.topology.interface_ipv6(port, false),
            workspace.topology.ipv6_gateway(id, false),
            matches!(
                workspace.topology.ipv6_discovery(port, false),
                Some(Discovery::Automatic {})
            ),
        );
        if self.endpoint != Some(port) || current != self.model {
            self.reset(port, current);
        }
        egui::CollapsingHeader::new(tr("IPv6 configuration", "Настройка IPv6"))
            .id_salt(("host-ipv6", id.get()))
            .show(ui, |ui| {
                let changed_mode = ui.checkbox(&mut self.automatic, tr(
                    "Enable automatic IPv6 (SLAAC)", "Автонастройка IPv6 (SLAAC)",
                )).changed();
                if self.automatic {
                    ui.weak(tr(
                        "Manual addresses and gateway take priority.",
                        "Ручные адреса и шлюз имеют приоритет.",
                    ));
                }
                ui.label(tr("Unicast address / prefix", "Unicast-адрес / префикс"));
                let first = ui.add(
                    egui::TextEdit::singleline(&mut self.unicast)
                        .desired_width(200.0).char_limit(49).hint_text("2001:db8::1/64"),
                ).changed();
                let unicast = parse_ipv6_field(&self.unicast, false);
                if unicast.is_err() {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "Enter an IPv6 unicast address and prefix, or leave this blank.",
                        "Введите IPv6 unicast-адрес с префиксом или оставьте поле пустым.",
                    ));
                }
                ui.label(tr("Link-local address / prefix", "Локальный адрес канала / префикс"));
                let second = ui.add(
                    egui::TextEdit::singleline(&mut self.link_local)
                        .desired_width(200.0).char_limit(49).hint_text("fe80::1/64"),
                ).changed();
                let link_local = parse_ipv6_field(&self.link_local, true);
                if link_local.is_err() {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "Enter a link-local address in fe80::/64 with /64, or leave this blank.",
                        "Введите адрес канала из fe80::/64 с префиксом /64 или оставьте поле пустым.",
                    ));
                }
                ui.label(tr("Default IPv6 gateway", "Основной шлюз IPv6"));
                let third = ui.add(
                    egui::TextEdit::singleline(&mut self.gateway)
                        .desired_width(200.0).char_limit(45).hint_text("fe80::1"),
                ).changed();
                let gateway = parse_gateway_ipv6(&self.gateway, port.port);
                if gateway.is_err() {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "Enter an IPv6 unicast address without a prefix, or leave this blank.",
                        "Введите IPv6 unicast-адрес без префикса или оставьте поле пустым.",
                    ));
                }
                if first || second || third || changed_mode { self.invalid_apply = false; }
                let dirty = self.unicast != format_ipv6(current.0.and_then(InterfaceV6::unicast))
                    || self.link_local != format_ipv6(current.0.and_then(InterfaceV6::link_local))
                    || self.gateway != format_gateway_ipv6(current.1)
                    || self.automatic != current.2;
                ui.horizontal_wrapped(|ui| {
                    let valid = unicast.is_ok() && link_local.is_ok() && gateway.is_ok();
                    if ui.add_enabled(dirty && valid,
                        egui::Button::new(locale.get(Text::ConfigApply))).clicked() {
                        self.invalid_apply = set_ipv6_configuration(
                            workspace, port, &self.unicast, &self.link_local, &self.gateway, self.automatic,
                        ).is_err();
                        if !self.invalid_apply {
                            self.reset(port, (
                                workspace.topology.interface_ipv6(port, false),
                                workspace.topology.ipv6_gateway(id, false),
                                self.automatic,
                            ));
                        }
                    }
                    if ui.add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод"))).clicked() {
                        self.reset(port, current);
                    }
                });
                if self.invalid_apply {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "This IPv6 configuration could not be applied.",
                        "Не удалось применить настройки IPv6.",
                    ));
                }
                ui.weak(tr(
                    "Leave a field blank to clear it. The gateway must be reachable on this link.",
                    "Пустое поле удаляет настройку. Шлюз должен находиться в этой сети.",
                ));
                workspace.dhcpv6_leases.poll(workspace.revision, &mut workspace.ipv6_host);
                let can_advance = workspace.ipv6_host.active(port).is_some()
                    || workspace.dhcpv6_leases.has_observations();
                if ui.add_enabled(
                    can_advance && !dirty,
                    egui::Button::new(tr("+10 virtual seconds", "+10 виртуальных секунд")),
                ).on_hover_text(tr(
                    "Advance both SLAAC and DHCPv6 lifetimes.",
                    "Продвинуть время действия адресов SLAAC и DHCPv6.",
                )).clicked() {
                    workspace.ipv6_host.advance();
                }
                if current.2 {
                    let revision = workspace.revision;
                    let mut problem = self.observation_problem.and_then(
                        |(observed, problem)| (observed == revision).then_some(problem),
                    );
                    workspace.ipv6_host.show(ui, &workspace.topology, port, locale, dirty, &mut problem);
                    self.observation_problem = problem.map(|value| (revision, value));
                }
                workspace.dhcpv6_leases.show(
                    ui, (&workspace.topology, workspace.revision, port, locale, dirty),
                    workspace.ipv6_host.now(),
                );
                self.dhcpv6_dns.show(ui, workspace, port, locale, dirty);
            });
    }
}

pub(super) fn format_ipv6(value: Option<AddressV6>) -> String {
    value.map_or_else(String::new, |address| {
        format!("{}/{}", address.address(), address.network().prefix())
    })
}

fn format_gateway_ipv6(value: Option<GatewayV6>) -> String {
    value.map_or_else(String::new, |gateway| gateway.next_hop.to_string())
}

pub(super) fn parse_gateway_ipv6(
    value: &str,
    port: u16,
) -> Result<Option<GatewayV6>, Ipv6ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let next_hop: Ipv6Addr = value.parse().map_err(|_| Ipv6ConfigError::Gateway)?;
    let prefix = if next_hop.is_unicast_link_local() {
        64
    } else {
        128
    };
    AddressV6::new(next_hop, prefix).ok_or(Ipv6ConfigError::Gateway)?;
    Ok(Some(GatewayV6 { port, next_hop }))
}

pub(super) fn parse_ipv6_field(
    value: &str,
    link_local: bool,
) -> Result<Option<AddressV6>, Ipv6ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let failure = if link_local {
        Ipv6ConfigError::LinkLocal
    } else {
        Ipv6ConfigError::Unicast
    };
    let (address, prefix) = value.split_once('/').ok_or(failure)?;
    let address: Ipv6Addr = address.parse().map_err(|_| failure)?;
    let prefix = prefix.parse().map_err(|_| failure)?;
    if address.is_unicast_link_local() != link_local {
        return Err(failure);
    }
    AddressV6::new(address, prefix).map(Some).ok_or(failure)
}

#[cfg(test)]
fn set_ipv6(
    workspace: &mut Workspace,
    port: Endpoint,
    unicast: &str,
    link_local: &str,
) -> Result<(), Ipv6ConfigError> {
    let gateway = format_gateway_ipv6(workspace.topology.ipv6_gateway(port.node, false));
    let automatic = matches!(
        workspace.topology.ipv6_discovery(port, false),
        Some(Discovery::Automatic {})
    );
    set_ipv6_configuration(workspace, port, unicast, link_local, &gateway, automatic)
}

fn set_ipv6_configuration(
    workspace: &mut Workspace,
    port: Endpoint,
    unicast: &str,
    link_local: &str,
    gateway: &str,
    automatic: bool,
) -> Result<(), Ipv6ConfigError> {
    let unicast = parse_ipv6_field(unicast, false)?;
    let link_local = parse_ipv6_field(link_local, true)?;
    let gateway = parse_gateway_ipv6(gateway, port.port)?;
    let mut candidate = workspace.console_draft();
    candidate
        .cli_set_running_interface_ipv6(port, InterfaceV6::new(unicast, link_local))
        .map_err(|_| Ipv6ConfigError::Apply)?;
    candidate
        .cli_set_running_ipv6_gateway(port.node, gateway)
        .map_err(|_| Ipv6ConfigError::Apply)?;
    candidate
        .cli_set_running_ipv6_discovery(port, automatic.then_some(Discovery::Automatic {}))
        .map_err(|_| Ipv6ConfigError::Apply)?;
    let previous = workspace.topology.clone();
    workspace.commit_console_draft(candidate);
    workspace.record_if_changed(previous);
    Ok(())
}

fn ospf_v4(
    workspace: &Workspace,
    locale: Locale,
) -> Result<Option<&netlab_packet_core::ospf::Session>, &'static str> {
    use netlab_device_cli::OspfView;
    match workspace
        .ospf
        .view(netlab_topology::ospf::Version::V2, workspace.revision)
    {
        OspfView::Ready(session) => Ok(Some(session)),
        OspfView::Idle => Ok(None),
        OspfView::Advancing => Err(word(
            locale,
            "OSPFv2 is updating routes. Try again after the step finishes.",
            "OSPFv2 обновляет маршруты. Повторите команду после завершения шага.",
        )),
    }
}

fn eigrp_v4(
    workspace: &Workspace,
    locale: Locale,
) -> Result<Option<&netlab_packet_core::eigrp::Session>, &'static str> {
    use netlab_device_cli::EigrpView;
    match workspace.eigrp.view(workspace.revision) {
        EigrpView::Ready(session) => Ok(Some(session)),
        EigrpView::Idle => Ok(None),
        EigrpView::Advancing => Err(word(
            locale,
            "EIGRP is updating routes. Try again after the step finishes.",
            "EIGRP обновляет маршруты. Повторите команду после завершения шага.",
        )),
    }
}

fn desktop_echo(
    workspace: &Workspace,
    at: Endpoint,
    target: Ipv6Addr,
    size: usize,
    limit: std::num::NonZeroU8,
    mtu: Option<usize>,
) -> Result<netlab_packet_core::ipv6::DirectReport, netlab_packet_core::ipv6::DirectError> {
    use netlab_packet_core::ipv6::{
        EchoPathMtus, HostObservations, routed_echo_with_observations, routed_echo_with_path_mtus,
    };
    let (now, slaac) = workspace.ipv6_host.timing();
    let dhcp: Vec<_> = workspace.dhcpv6_leases.live(now).collect();
    let observations = HostObservations {
        now,
        slaac,
        dhcp: &dhcp,
    };
    let path = mtu.map(|mtu| EchoPathMtus {
        request: mtu,
        reply: mtu,
    });
    let ripng = workspace.ripng.session();
    if let netlab_device_cli::OspfView::Ready(ospf) = workspace
        .ospf
        .view(netlab_topology::ospf::Version::V3, workspace.revision)
    {
        return ospf.echo_v6_with_ripng(at, target, size, limit, observations, (path, ripng));
    }
    if let Some(session) = ripng {
        return session.echo_with_path_mtus(at, target, size, limit, observations, path);
    }
    match path {
        Some(path) => routed_echo_with_path_mtus(
            &workspace.topology,
            at,
            target,
            size,
            limit,
            observations,
            path,
        ),
        None => routed_echo_with_observations(
            &workspace.topology,
            at,
            target,
            size,
            limit,
            observations,
        ),
    }
}

fn ipv6_routes_pending(workspace: &Workspace, locale: Locale) -> Option<String> {
    if matches!(
        workspace
            .ospf
            .view(netlab_topology::ospf::Version::V3, workspace.revision),
        netlab_device_cli::OspfView::Advancing
    ) {
        return Some(
            word(
                locale,
                "OSPFv3 is updating routes. Try again after the step finishes.",
                "OSPFv3 обновляет маршруты. Повторите команду после завершения шага.",
            )
            .into(),
        );
    }
    workspace.ripng.is_advancing(workspace.revision).then(|| {
        word(
            locale,
            "RIPng is updating routes. Try again after the step finishes.",
            "RIPng обновляет маршруты. Повторите команду после завершения шага.",
        )
        .into()
    })
}

fn milliseconds(tick: netlab_simulation_core::Tick) -> f64 {
    tick.0 as f64 * netlab_simulation_core::MICROS_PER_TICK as f64 / 1000.0
}

fn reply_line(
    locale: Locale,
    ip: impl std::fmt::Display,
    bytes: usize,
    rtt: netlab_simulation_core::Tick,
    ttl: Option<u8>,
) -> String {
    let tr = |en, ru| word(locale, en, ru);
    let elapsed = milliseconds(rtt);
    let timing = if elapsed > 0.0 && elapsed < 1.0 {
        format!("{}<1{}", tr("time", "время"), tr("ms", "мс"))
    } else {
        format!("{}={elapsed:.1}{}", tr("time", "время"), tr("ms", "мс"))
    };
    let ttl = ttl.map_or_else(String::new, |value| format!(" TTL={value}"));
    format!(
        "{} {ip}: {}={bytes} {timing}{ttl}",
        tr("Reply from", "Ответ от"),
        tr("bytes", "байт")
    )
}

fn hop_line(
    locale: Locale,
    hop: u8,
    address: impl std::fmt::Display,
    rtt: Option<netlab_simulation_core::Tick>,
) -> String {
    let ms = rtt.map_or_else(
        || "—".into(),
        |tick| format!("{:.1} {}", milliseconds(tick), word(locale, "ms", "мс")),
    );
    format!("{hop:>2}  {ms:>9}  {address}")
}

fn trace_summary(locale: Locale, reached: bool, max_hops: u8) -> String {
    if reached {
        word(locale, "Trace complete.", "Трассировка завершена.").into()
    } else {
        format!(
            "{} {max_hops}.",
            word(
                locale,
                "Destination not reached; maximum hops:",
                "Назначение недоступно; максимум переходов:"
            )
        )
    }
}

#[derive(Default)]
struct PingStats {
    sent: usize,
    received: usize,
}
impl PingStats {
    fn observe(&mut self, measured: Option<Option<netlab_simulation_core::Tick>>) {
        if let Some(reply) = measured {
            self.sent = self.sent.saturating_add(1);
            self.received = self.received.saturating_add(usize::from(reply.is_some()));
        }
    }
    fn line(&self, locale: Locale) -> String {
        let tr = |en, ru| word(locale, en, ru);
        let lost = self.sent.saturating_sub(self.received);
        let loss = lost
            .saturating_mul(100)
            .checked_div(self.sent)
            .unwrap_or_default();
        format!(
            "{}: {}: {}, {}: {}, {}: {lost} ({loss}% {})",
            tr("Packets", "Пакеты"),
            tr("Sent", "Отправлено"),
            self.sent,
            tr("Received", "Получено"),
            self.received,
            tr("Lost", "Потеряно"),
            tr("loss", "потерь")
        )
    }
}

fn ping_ipv6(
    workspace: &Workspace,
    id: NodeId,
    text: &str,
    size: usize,
    mtu: Option<usize>,
    locale: Locale,
    measured: &mut Option<Option<netlab_simulation_core::Tick>>,
) -> String {
    use netlab_packet_core::ipv6::DirectError;
    let tr = |en, ru| word(locale, en, ru);
    let Ok(ip) = text.parse::<Ipv6Addr>() else {
        return tr("Enter a numeric IPv6 address.", "Введите IPv6-адрес.").into();
    };
    if let Some(message) = ipv6_routes_pending(workspace, locale) {
        return message;
    }
    let port = Endpoint { node: id, port: 0 };
    let result = desktop_echo(
        workspace,
        port,
        ip,
        size,
        std::num::NonZeroU8::new(64).unwrap(),
        mtu,
    );
    *measured = match &result {
        Ok(report) => Some(Some(report.echo_rtt)),
        Err(
            DirectError::InvalidAddress
            | DirectError::UnsupportedEndpoint
            | DirectError::Frame
            | DirectError::Scheduler,
        ) => None,
        Err(_) => Some(None),
    };
    match result {
        Ok(report) => reply_line(locale, ip, size, report.echo_rtt, None),
        Err(DirectError::Icmp { from, reason, .. }) => {
            use netlab_packet_core::ipv6::IcmpError;
            let source = tr("IPv6 error from", "Ошибка IPv6 от");
            match reason {
                IcmpError::HopLimitExceeded => format!(
                    "{source} {from}: {}",
                    tr("Hop limit exceeded.", "Превышен лимит переходов."),
                ),
                IcmpError::PacketTooBig { mtu } => format!(
                    "{source} {from}: {} (MTU {mtu}).",
                    tr("Packet too big", "Слишком большой пакет"),
                ),
            }
        }
        Err(DirectError::Link(state)) => format!(
            "{}: {}",
            tr("No IPv6 reply", "Нет ответа IPv6"),
            locale.get(link_state_label(state))
        ),
        Err(problem) => match problem {
            DirectError::UnsupportedEndpoint => tr(
                "IPv6 ping currently needs virtual PC/server Ethernet ports on copper.",
                "Для IPv6 ping пока нужны медные Ethernet-порты виртуальных ПК или серверов.",
            ),
            DirectError::InvalidAddress => tr(
                "Configure a matching source IPv6 address and use a unicast destination.",
                "Настройте IPv6-адрес источника того же типа и укажите unicast-адрес назначения.",
            ),
            DirectError::OffLink => tr(
                "No IPv6 route to the destination from this interface.",
                "С этого интерфейса нет маршрута IPv6 до адреса назначения.",
            ),
            DirectError::NoNeighbor => tr(
                "No IPv6 neighbor replied for that address.",
                "Сосед IPv6 с этим адресом не ответил.",
            ),
            DirectError::NoEchoReply => tr(
                "No IPv6 Echo Reply. Check the destination and return route.",
                "Ответ IPv6 не получен. Проверьте узел назначения и обратный маршрут.",
            ),
            DirectError::MtuExceeded => tr(
                "IPv6 packet exceeds the link MTU or the link MTU is below 1280.",
                "Пакет IPv6 превышает MTU канала или MTU канала меньше 1280.",
            ),
            DirectError::LinkLoss(_) => tr(
                "No IPv6 reply: a frame was lost on the virtual link.",
                "Нет ответа IPv6: кадр потерян на виртуальном канале.",
            ),
            DirectError::Link(_)
            | DirectError::Icmp { .. }
            | DirectError::Frame
            | DirectError::Scheduler => tr(
                "The simulator could not complete IPv6 ping.",
                "Симулятор не смог выполнить IPv6 ping.",
            ),
        }
        .into(),
    }
}

fn trace_ipv6(
    workspace: &Workspace,
    id: NodeId,
    text: &str,
    max_hops: u8,
    locale: Locale,
) -> Vec<String> {
    use netlab_packet_core::ipv6::{DirectError, IcmpError};
    let tr = |en, ru| word(locale, en, ru);
    let Some(ip) = text
        .parse::<Ipv6Addr>()
        .ok()
        .filter(|ip| netlab_topology::ipv6::is_unicast(*ip))
    else {
        return vec![
            tr(
                "Enter a numeric unicast IPv6 address.",
                "Введите числовой unicast-адрес IPv6.",
            )
            .into(),
        ];
    };
    if let Some(message) = ipv6_routes_pending(workspace, locale) {
        return vec![message];
    }
    let port = Endpoint { node: id, port: 0 };
    let mut rows = Vec::new();
    let mut reached = false;
    for ttl in 1..=max_hops.min(30) {
        let limit = std::num::NonZeroU8::new(ttl).expect("positive trace limit");
        match desktop_echo(workspace, port, ip, 32, limit, None) {
            Ok(report) => {
                rows.push(hop_line(locale, ttl, ip, Some(report.echo_rtt)));
                reached = true;
                break;
            }
            Err(DirectError::Icmp {
                from,
                reason: IcmpError::HopLimitExceeded,
                rtt,
            }) => {
                rows.push(hop_line(locale, ttl, from, rtt));
            }
            Err(DirectError::NoEchoReply | DirectError::NoNeighbor | DirectError::LinkLoss(_)) => {
                rows.push(format!(
                    "{ttl:>2}  *  {}",
                    tr("Request timed out.", "Превышено время ожидания.")
                ));
            }
            Err(_) => {
                rows.push(
                    tr(
                        "Virtual IPv6 trace unavailable.",
                        "Виртуальная трассировка IPv6 недоступна.",
                    )
                    .into(),
                );
                break;
            }
        }
    }
    rows.push(trace_summary(locale, reached, max_hops));
    rows
}

impl ComputerDesktop {
    /// Raising a managed panel must not leave the previous computer's text
    /// input active. Restore only the terminal that is actually displayed.
    pub(crate) fn refocus_terminal(&mut self) {
        match self.tab {
            Tab::Prompt => self.line_editor.refocus(),
            Tab::Console => {
                if let Some(session) = &mut self.console {
                    session.terminal.editor.refocus();
                }
            }
            _ => {}
        }
    }

    pub(crate) fn cancel_transfers(&mut self) {
        self.browser.cancel();
        self.continuous_ping = None;
        self.mail.cancel();
        self.snmp.cancel();
        self.aaa.cancel();
        self.ftp.cancel();
        self.tftp.cancel();
        self.ntp.cancel();
        self.syslog.cancel();
    }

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
        probe: Option<&netlab_packet_core::EchoSession>,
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
                .prompt_ui(ui, workspace, link.target, locale, probe);
        }
    }

    pub(super) fn show_ip_tab(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) -> egui::scroll_area::ScrollAreaOutput<()> {
        let tr = |en, ru| word(locale, en, ru);
        egui::ScrollArea::vertical()
            .id_salt(("pc-ip-configuration", id.get()))
            .auto_shrink([false, false])
            .show(ui, |ui| {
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
                    let active = workspace.dhcp_address(id).is_some();
                    ui.horizontal_wrapped(|ui| {
                        let result = if active {
                            if ui.button(tr("Renew lease", "Продлить аренду")).clicked()
                            {
                                Some(workspace.renew_ipv4(id).map(|_| ()))
                            } else if ui.button(tr("Release lease", "Освободить адрес")).clicked()
                            {
                                Some(workspace.release_ipv4(id).and_then(|delivered| {
                                    if delivered {
                                        Ok(())
                                    } else {
                                        Err(crate::services::DhcpProblem::ReleaseNotDelivered)
                                    }
                                }))
                            } else {
                                None
                            }
                        } else if ui
                            .button(tr("Request IPv4 address", "Запросить IPv4-адрес"))
                            .clicked()
                        {
                            Some(workspace.acquire_ipv4(id).map(|_| ()))
                        } else {
                            None
                        };
                        if let Some(result) = result {
                            self.last_probe = None;
                            self.dhcp_error = result.err().map(|error| (workspace.revision, error));
                        }
                    });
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
                        "Independent scopes retain leases across unrelated layout changes.",
                        "Независимые пулы сохраняют аренды при изменении расположения устройств.",
                    ));
                } else {
                    show_ip_config(ui, workspace, id, &mut self.ipv4, &mut self.gateway, locale);
                    show_dns_config(ui, workspace, id, &mut self.dns, locale);
                }
                let radio_only = workspace
                    .topology
                    .node(id)
                    .is_some_and(|n| n.model == Some(netlab_topology::EquipmentModel::Smartphone));
                if !radio_only {
                    self.ipv6.show(ui, workspace, id, locale);
                }
                if workspace.topology.node(id).is_some_and(|n| {
                    n.model
                        .is_some_and(netlab_topology::EquipmentModel::is_mobile_client)
                }) {
                    ui.label(
                        if workspace
                            .wireless
                            .access_point(&workspace.topology, id)
                            .is_some()
                        {
                            tr("Wi-Fi connected", "Wi-Fi подключён")
                        } else {
                            tr("Wi-Fi not connected", "Wi-Fi не подключён")
                        },
                    );
                    if radio_only {
                        ui.weak(tr(
                            "IPv6 over Wi-Fi is not yet simulated.",
                            "IPv6 через Wi-Fi пока не моделируется.",
                        ));
                    }
                }
                if let Some(state) = workspace
                    .topology
                    .link_state(Endpoint { node: id, port: 0 })
                {
                    ui.label(locale.get(link_state_label(state)));
                }
            })
    }

    #[allow(clippy::too_many_arguments)] // Device apps share the existing per-device editors.
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
        probe: Option<&netlab_packet_core::EchoSession>,
        voip: &mut crate::voip_ui::Editor,
        wireless: &mut crate::wireless_ui::Editor,
    ) {
        let tr = |en, ru| word(locale, en, ru);
        if self.tab == Tab::Home {
            self.launcher(
                ui,
                locale,
                workspace.topology.node(id).and_then(|n| n.model),
            );
            return;
        }
        let title = self.tab.caption(locale);
        ui.horizontal(|ui| {
            if ui.button(tr("< Desktop", "< Рабочий стол")).clicked() {
                self.tab = Tab::Home;
                self.line_editor.refocus();
                if let Some(console) = &mut self.console {
                    console.terminal.editor.refocus();
                }
                self.cancel_transfers();
            }
            ui.strong(title);
        });
        ui.separator();
        if self.tab == Tab::Home {
            return;
        }
        if self.tab == Tab::RemoteConsole {
            self.remote_console.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Phone {
            voip.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Wireless {
            wireless.show(ui, workspace, id, locale);
            return;
        }
        if self.tab != Tab::Aaa {
            self.aaa.cancel();
        }
        if self.tab != Tab::Snmp {
            self.snmp.cancel();
        }
        if self.tab != Tab::Mail {
            self.mail.cancel();
        }
        if self.tab != Tab::Ftp {
            self.ftp.cancel();
        }
        self.tftp.poll(workspace);
        self.ntp.poll(workspace);
        self.syslog.poll(workspace);
        if self.tab == Tab::Files {
            egui::ScrollArea::vertical()
                .id_salt(("device-files", id.get()))
                .show(ui, |ui| {
                    self.files.show(ui, workspace, id, locale);
                });
            return;
        }
        if self.tab == Tab::Aaa {
            self.aaa.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Snmp {
            self.snmp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Mail {
            self.mail.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Syslog {
            self.syslog.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Ntp {
            self.ntp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Ftp {
            self.ftp.poll(workspace);
            egui::ScrollArea::vertical()
                .id_salt(("ftp-client", id.get()))
                .show(ui, |ui| {
                    self.ftp.show(ui, workspace, id, locale);
                });
            return;
        }
        if self.tab == Tab::Tftp {
            self.tftp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Browser {
            self.browser.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == Tab::Console {
            self.console_ui(ui, workspace, id, locale, probe);
            return;
        }
        if self.tab == Tab::Ip {
            self.show_ip_tab(ui, workspace, id, locale);
            return;
        }
        self.show_prompt(ui, workspace, id, locale);
    }

    fn launcher(
        &mut self,
        ui: &mut egui::Ui,
        locale: Locale,
        model: Option<netlab_topology::EquipmentModel>,
    ) {
        let tr = |en, ru| word(locale, en, ru);
        ui.heading(tr("Applications", "Приложения"));
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                use netlab_topology::EquipmentModel;
                let standard = [
                    Tab::Ip,
                    Tab::Prompt,
                    Tab::Console,
                    Tab::RemoteConsole,
                    Tab::Browser,
                    Tab::Wireless,
                    Tab::Phone,
                    Tab::Files,
                    Tab::Ftp,
                    Tab::Tftp,
                    Tab::Mail,
                    Tab::Ntp,
                    Tab::Syslog,
                    Tab::Snmp,
                    Tab::Aaa,
                ];
                let mut mobile = vec![
                    Tab::Wireless,
                    Tab::Ip,
                    Tab::Prompt,
                    Tab::Browser,
                    Tab::Phone,
                    Tab::Mail,
                    Tab::Files,
                    Tab::RemoteConsole,
                    Tab::Ftp,
                    Tab::Tftp,
                    Tab::Ntp,
                    Tab::Syslog,
                    Tab::Snmp,
                    Tab::Aaa,
                ];
                if model == Some(EquipmentModel::Laptop) {
                    mobile.insert(3, Tab::Console);
                }
                let apps = if model.is_some_and(EquipmentModel::is_mobile_client) {
                    mobile.as_slice()
                } else {
                    standard.as_slice()
                };
                let spacing = 8.0;
                let cols = ((ui.available_width() + spacing) / (114.0 + spacing))
                    .floor()
                    .clamp(1.0, 5.0) as usize;
                let width =
                    ((ui.available_width() - (cols - 1) as f32 * spacing) / cols as f32).max(30.0);
                ui.spacing_mut().item_spacing = egui::vec2(spacing, spacing);
                for row in apps.chunks(cols) {
                    ui.horizontal(|ui| {
                        for &app in row {
                            if crate::desktop_icons::tile(
                                ui,
                                app.caption(locale),
                                app.icon(),
                                width,
                            ) {
                                self.tab = app;
                                self.line_editor.refocus();
                            }
                        }
                    });
                }
            });
    }

    fn show_prompt(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        use crate::terminal_ui::Action;
        let tr = |en, ru| word(locale, en, ru);
        ui.weak(tr(
            "Up/Down History   Ctrl+C Interrupt   Ctrl+L Clear   help",
            "Вверх/вниз: история   Ctrl+C Прервать   Ctrl+L Очистить   help",
        ));
        let salt = ("pc-command-prompt", id.get());
        let prompt = if self.continuous_ping.is_some() {
            ""
        } else {
            "PC>"
        };
        let action = self.line_editor.show(
            ui,
            salt,
            prompt,
            &mut self.input,
            &self.history,
            netlab_device_cli::settings::MAX_COMMAND_BYTES + 1,
            false,
        );
        match action {
            Action::Submit(line) if self.continuous_ping.is_none() => {
                let display = netlab_device_cli::redact_command(&line);
                if !line.trim().is_empty() && line == display {
                    self.line_editor.remember(&line);
                }
                if line.trim().eq_ignore_ascii_case("cls") {
                    self.history.clear();
                } else {
                    self.append(format!("PC> {display}"));
                    let args: Vec<_> = line.split_ascii_whitespace().collect();
                    if self.remote_console.command(&args) {
                        self.tab = Tab::RemoteConsole;
                        self.line_editor.clear_queue();
                        return;
                    }
                    let target = match args.as_slice() {
                        [cmd, flag, target]
                            if cmd.eq_ignore_ascii_case("ping")
                                && flag.eq_ignore_ascii_case("-t") =>
                        {
                            Some(*target)
                        }
                        [cmd, target, flag]
                            if cmd.eq_ignore_ascii_case("ping")
                                && flag.eq_ignore_ascii_case("-t") =>
                        {
                            Some(*target)
                        }
                        _ => None,
                    };
                    if let Some(target) = target {
                        self.line_editor.clear_queue();
                        self.continuous_stats = PingStats::default();
                        self.continuous_ping =
                            Some((format!("ping {target}"), std::time::Instant::now()));
                    } else if !line.trim().is_empty() {
                        for line in self.command(workspace, id, &line, locale) {
                            self.append(line);
                        }
                    }
                }
                self.line_editor.cursor_to_end(ui, salt, &self.input);
            }
            Action::Interrupt => {
                let interrupted_ping = self.continuous_ping.take().is_some();
                let input = std::mem::take(&mut self.input);
                self.append(format!(
                    "{prompt} {}^C",
                    netlab_device_cli::redact_command(&input)
                ));
                if interrupted_ping && self.continuous_stats.sent > 0 {
                    self.append(self.continuous_stats.line(locale));
                }
            }
            Action::Clear => self.history.clear(),
            Action::PasteRejected => self.append(
                tr(
                    "Paste exceeds terminal limits.",
                    "Вставленный текст превышает лимит терминала.",
                )
                .into(),
            ),
            _ => {}
        }
        if let Some((line, next)) = self.continuous_ping.clone() {
            let now = std::time::Instant::now();
            if now >= next {
                for output in self.command_inner(workspace, id, &line, locale, false) {
                    self.append(output);
                }
                self.continuous_stats.observe(self.last_ping_measurement);
                self.continuous_ping = Some((line, now + std::time::Duration::from_millis(750)));
            }
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    fn append(&mut self, line: String) {
        if self.history.len() >= HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(line);
    }

    fn trace_ipv4(
        &self,
        workspace: &Workspace,
        id: NodeId,
        target: Ipv4Addr,
        limit: std::num::NonZeroU16,
        locale: Locale,
    ) -> Vec<String> {
        let tr = |en, ru| word(locale, en, ru);
        let one = |text: &'static str| vec![text.into()];
        let project = &workspace.topology;
        let dhcp = workspace
            .dhcp
            .as_ref()
            .filter(|(rev, _)| *rev == workspace.revision)
            .map(|(_, service)| service);
        let ospf = match ospf_v4(workspace, locale) {
            Ok(value) => value,
            Err(message) => return one(message),
        };
        let eigrp = match eigrp_v4(workspace, locale) {
            Ok(value) => value,
            Err(message) => return one(message),
        };
        let radio = project.wireless_client_available(id)
            && workspace.wireless.access_point(project, id).is_some();
        let result = if radio {
            match workspace
                .wireless
                .routed_cell(&workspace.leased_project(), id)
            {
                Ok(cell) => cell.trace(target, limit),
                Err(error) => {
                    return vec![format!(
                        "{}: {error:?}",
                        tr("Radio route unavailable", "Маршрут Wi-Fi недоступен")
                    )];
                }
            }
        } else if let Some(eigrp) = eigrp {
            let sources = netlab_packet_core::eigrp::ProbeSources {
                ospf,
                rip: workspace.rip.as_ref(),
                dhcp,
            };
            eigrp.trace_with_sources(id, target, limit, sources)
        } else if let Some(ospf) = ospf {
            ospf.trace_v4(id, target, limit, workspace.rip.as_ref(), dhcp)
        } else if let Some(rip) = &workspace.rip {
            rip.trace_with_dhcp(id, target, limit, dhcp)
        } else if let Some(runtime) = dhcp {
            runtime.trace_route(Endpoint { node: id, port: 0 }, target, limit)
        } else {
            netlab_packet_core::project_trace_route(&workspace.bridged_project(), id, target, limit)
        };
        match result {
            Ok(hops) => {
                use netlab_packet_core::TraceOutcome;
                let reached = hops
                    .iter()
                    .any(|hop| matches!(hop.outcome, TraceOutcome::Reached { .. }));
                let mut lines: Vec<_> = hops
                    .into_iter()
                    .map(|hop| match hop.outcome {
                        TraceOutcome::ExpiredAt(ip) => {
                            hop_line(locale, hop.ttl, ip, hop.response_rtt)
                        }
                        TraceOutcome::Reached { address, rtt } => {
                            hop_line(locale, hop.ttl, address, Some(rtt))
                        }
                        TraceOutcome::NoResponse => format!(
                            "{:>2}  *  {}",
                            hop.ttl,
                            tr("Request timed out.", "Превышено время ожидания.")
                        ),
                    })
                    .collect();
                lines.push(trace_summary(locale, reached, limit.get().min(30) as u8));
                lines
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

    pub(super) fn command(
        &mut self,
        workspace: &mut Workspace,
        id: NodeId,
        input: &str,
        locale: Locale,
    ) -> Vec<String> {
        self.command_inner(workspace, id, input, locale, true)
    }

    fn command_inner(
        &mut self,
        workspace: &mut Workspace,
        id: NodeId,
        input: &str,
        locale: Locale,
        allow_series: bool,
    ) -> Vec<String> {
        self.last_ping_measurement = None;
        let tr = |en, ru| word(locale, en, ru);
        let one = |text: &'static str| vec![text.into()];
        if netlab_device_cli::settings::is_command(input) {
            if workspace
                .topology
                .node(id)
                .is_none_or(|node| node.profile != Profile::Computer)
            {
                return one(tr("Invalid device.", "Недопустимое устройство."));
            }
            let before = workspace.topology.clone();
            return match netlab_device_cli::settings::execute(
                &mut workspace.topology,
                id,
                input,
                true,
            ) {
                Ok(output) => {
                    workspace.record_cli_change(before);
                    output.lines().map(str::to_owned).collect()
                }
                Err(problem) => vec![format!(
                    "{}: {problem:?}",
                    tr("Configuration error", "Ошибка конфигурации")
                )],
            };
        }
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
        if self.last_probe.as_ref().is_some_and(|probe| {
            probe.revision != workspace.revision
                || probe.wireless_revision != workspace.wireless.revision()
        }) {
            self.last_probe = None;
        }
        let lower = input.to_ascii_lowercase();
        let args: Vec<_> = lower.split_ascii_whitespace().collect();
        if allow_series
            && args.first() == Some(&"ping")
            && (matches!(args.as_slice(), ["ping", _] | ["ping", "-6", _])
                || args
                    .iter()
                    .any(|arg| matches!(*arg, "-n" | "-c" | "-4" | "-l")))
        {
            let Some(series) = command_options::ping(&args[1..]) else {
                return one("ping [-4|-6] [-n 1-20] [-l bytes (IPv6)] <target>");
            };
            let canonical = match series.family {
                command_options::Family::V6 => {
                    if let Some(size) = series.size {
                        format!("ping -6 {} {size}", series.target)
                    } else {
                        format!("ping -6 {}", series.target)
                    }
                }
                _ => format!("ping {}", series.target),
            };
            if series.family == command_options::Family::V4 && series.target.contains(':') {
                return one(tr("An IPv4 target is required.", "Требуется адрес IPv4."));
            }
            let mut lines = Vec::new();
            let mut stats = PingStats::default();
            for _ in 0..series.count {
                let output = self.command_inner(workspace, id, &canonical, locale, false);
                let measurement = self.last_ping_measurement;
                lines.extend(output);
                if measurement.is_none() {
                    break;
                }
                stats.observe(measurement);
            }
            if stats.sent > 0 {
                lines.push(stats.line(locale));
            }
            return lines;
        }
        match args.as_slice() {
            ["help"] | ["?"] | ["/?"] => vec![
                "ipconfig · ipconfig /all · ipconfig /renew · ipconfig /release".into(),
                "ping <IPv4|IPv6|hostname> · ping -6 <IPv6> [bytes [--mtu <1280–1500>]]".into(),
                "tracert / traceroute [-4|-6] [-d] [-h 1-30] <target> · arp -a".into(),
                "ping [-4|-6] [-n 1-20] <target> · ping -6 -l <bytes> <target>".into(),
                "route print · hostname · getmac".into(),
                "nslookup <hostname> · ping -t <host> · cls".into(),
                dns_prompt::USAGE.into(),
                "dns-time [seconds] · ipconfig /flushdns".into(),
            ],
            ["hostname"] => vec![
                project
                    .node(id)
                    .map(|node| node.name.clone())
                    .unwrap_or_default(),
            ],
            ["getmac"] | ["getmac", "/v"] => netlab_packet_core::virtual_mac_address(id)
                .map_or_else(
                    |_| {
                        one(tr(
                            "No virtual MAC address.",
                            "Нет виртуального MAC-адреса.",
                        ))
                    },
                    |mac| vec![command_options::mac_text(mac)],
                ),
            ["route", "print"] | ["route", "print", "-4"] | ["route", "print", "-6"] => {
                command_options::route_table(workspace, id, args.get(2).copied(), locale)
            }
            ["route", family @ ("-4" | "-6"), "print"] => {
                command_options::route_table(workspace, id, Some(family), locale)
            }
            ["arp", "-d", "*"] => {
                self.last_probe = None;
                one(tr(
                    "Last virtual ARP observation cleared.",
                    "Последняя запись виртуального ARP очищена.",
                ))
            }

            ["dns-time"] => self.dns_cache.clock(None, locale),
            ["dns-time", seconds] => self.dns_cache.clock(Some(seconds), locale),
            ["ipconfig", "/flushdns"] => self.dns_cache.flush(locale),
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
                        Ok(false) => {
                            vec![crate::services::DhcpProblem::ReleaseNotDelivered.message(locale)]
                        }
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
                if let Some(radio) = project.wireless(id, false) {
                    let association = workspace.wireless.access_point(project, id);
                    let status = if association.is_some() {
                        tr("associated", "подключён")
                    } else {
                        tr("not associated", "не подключён")
                    };
                    if let Some(ip) = radio.ipv4 {
                        lines.push(format!(
                            "Wi-Fi IPv4: {}/{} ({status})",
                            ip.address(),
                            ip.prefix()
                        ));
                    } else {
                        lines.push(format!("Wi-Fi: {status}"));
                    }
                }
                let port = Endpoint { node: id, port: 0 };
                let config = project.interface_ipv6(port, false);
                let learned = workspace.ipv6_host.active(port);
                let marker = |learned| if learned { " (SLAAC)" } else { "" };
                let unicast = config.and_then(InterfaceV6::unicast);
                if let Some(address) =
                    unicast.or_else(|| learned.and_then(|(row, now)| row.address_at(now)))
                {
                    lines.push(format!(
                        "IPv6: {}{}",
                        format_ipv6(Some(address)),
                        marker(unicast.is_none())
                    ));
                }
                if unicast.is_none() {
                    let now = workspace.ipv6_host.now();
                    if let Some((lease, address)) = workspace
                        .dhcpv6_leases
                        .lease(port, now)
                        .and_then(|lease| Some((lease, lease.address_at(now)?)))
                    {
                        let status = if lease.is_preferred_at(now) {
                            ""
                        } else {
                            tr(", deprecated", ", устарел")
                        };
                        lines.push(format!("IPv6: {address}/128 (DHCPv6{status})"));
                    }
                }
                let local = config.and_then(InterfaceV6::link_local);
                if let Some(address) = local.or_else(|| learned.map(|(row, _)| row.link_local())) {
                    lines.push(format!(
                        "{}: {}{}",
                        tr("IPv6 link-local", "IPv6, локальный адрес канала"),
                        format_ipv6(Some(address)),
                        marker(local.is_none()),
                    ));
                }
                let gateway = project.ipv6_gateway(id, false);
                if let Some(address) = gateway
                    .map(|value| value.next_hop)
                    .or_else(|| learned.and_then(|(row, now)| row.default_router_at(now)))
                {
                    lines.push(format!(
                        "{}: {}{}",
                        tr("Default IPv6 gateway", "Основной шлюз IPv6"),
                        address,
                        marker(gateway.is_none()),
                    ));
                }
                if args.len() == 2 {
                    let lease = workspace.dhcp_address(id);
                    let ipv4 = lease
                        .and_then(|lease| {
                            netlab_topology::HostIpv4::new(lease.lease.address, lease.prefix).ok()
                        })
                        .or_else(|| project.host_ipv4(id, false));
                    if let Some(ip) = ipv4 {
                        lines.push(format!(
                            "{}: {}",
                            tr("Subnet mask", "Маска подсети"),
                            command_options::mask(ip.prefix())
                        ));
                    }
                    if let Some(gateway) = lease
                        .and_then(|lease| lease.router)
                        .or_else(|| project.host_gateway(id, false))
                    {
                        lines.push(format!(
                            "{}: {gateway}",
                            tr("Default IPv4 gateway", "Основной шлюз IPv4")
                        ));
                    }
                    if let Ok(mac) = netlab_packet_core::virtual_mac_address(id) {
                        lines.push(format!(
                            "{}: {}",
                            tr("Physical address", "Физический адрес"),
                            command_options::mac_text(mac)
                        ));
                    }
                    lines.push(format!(
                        "DHCP: {}",
                        if project.dhcp_client(id, false) {
                            tr("enabled", "включён")
                        } else {
                            tr("disabled", "выключен")
                        }
                    ));
                    if let Some(lease) = lease {
                        lines.push(format!(
                            "{}: {}",
                            tr(
                                "Lease expires (virtual tick)",
                                "Аренда истекает (вирт. такт)"
                            ),
                            lease.lease.expires.0
                        ));
                    }
                    let saved = project
                        .host_ipv4(id, true)
                        .map(|ip| format!("{}/{}", ip.address(), ip.prefix()))
                        .unwrap_or_else(|| tr("not configured", "не настроен").into());
                    lines.push(format!("{}: {saved}", tr("Saved IPv4", "Сохранённый IPv4")));
                    if let Some(resolver) = workspace
                        .dhcp_address(id)
                        .and_then(|lease| lease.dns)
                        .or_else(|| project.host_dns(id, false))
                    {
                        lines.push(format!("DNS: {resolver}"));
                    }

                    if let Some(state) = project.link_state(Endpoint { node: id, port: 0 }) {
                        lines.push(format!("Ethernet: {}", locale.get(link_state_label(state))));
                    }
                }
                lines
            }
            ["tracert" | "traceroute", options @ ..] => {
                self.last_probe = None;
                let Some(options) = command_options::trace(options) else {
                    return one("tracert [-4|-6] [-d] [-h 1-30] <IPv4|IPv6|hostname>");
                };
                match options.family {
                    command_options::Family::V6 => {
                        trace_ipv6(workspace, id, options.target, options.max_hops, locale)
                    }
                    _ if options.family == command_options::Family::Any
                        && options.target.contains(':') =>
                    {
                        trace_ipv6(workspace, id, options.target, options.max_hops, locale)
                    }
                    _ => {
                        let target = match options.target.parse::<Ipv4Addr>() {
                            Ok(ip) => ip,
                            Err(_) => {
                                use netlab_packet_core::dns::{Name, Outcome};
                                let Some(name) = Name::parse(options.target) else {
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
                                    Ok(Outcome::NoData) => {
                                        return one(tr(
                                            "The name has no IPv4 address (A record).",
                                            "У имени нет записи A с адресом IPv4.",
                                        ));
                                    }
                                    _ => {
                                        return one(tr(
                                            "Virtual DNS lookup failed.",
                                            "Виртуальный DNS-запрос не удался.",
                                        ));
                                    }
                                }
                            }
                        };
                        self.trace_ipv4(
                            workspace,
                            id,
                            target,
                            std::num::NonZeroU16::new(u16::from(options.max_hops)).unwrap(),
                            locale,
                        )
                    }
                }
            }
            ["ping", "-6", target, bytes] | ["ping", "-6", target, bytes, "--mtu", _] => {
                self.last_probe = None;
                let maximum = netlab_packet_core::ipv6::MAX_ECHO_DATA;
                let Some(size) = bytes.parse::<usize>().ok().filter(|size| *size <= maximum) else {
                    return vec![format!(
                        "{} 0–{maximum}.",
                        tr(
                            "Enter payload bytes in the range",
                            "Введите размер данных в байтах:"
                        )
                    )];
                };
                let mtu = if args.len() == 6 {
                    let min = netlab_packet_core::ipv6::MIN_IPV6_MTU;
                    let max = maximum + 48; // Fixed IPv6 header and ICMPv6 Echo header.
                    let Some(value) = args[5]
                        .parse::<usize>()
                        .ok()
                        .filter(|mtu| (min..=max).contains(mtu))
                    else {
                        return vec![format!(
                            "{} {min}–{max}.",
                            tr(
                                "Enter a known path MTU in the range",
                                "Введите известный MTU пути:"
                            ),
                        )];
                    };
                    Some(value)
                } else {
                    None
                };
                vec![ping_ipv6(
                    workspace,
                    id,
                    target,
                    size,
                    mtu,
                    locale,
                    &mut self.last_ping_measurement,
                )]
            }
            ["ping", "-6", target] => {
                self.last_probe = None;
                vec![ping_ipv6(
                    workspace,
                    id,
                    target,
                    32,
                    None,
                    locale,
                    &mut self.last_ping_measurement,
                )]
            }
            ["ping", target] if target.contains(':') => {
                self.last_probe = None;
                vec![ping_ipv6(
                    workspace,
                    id,
                    target,
                    32,
                    None,
                    locale,
                    &mut self.last_ping_measurement,
                )]
            }
            ["ping", "-6", ..] => one("ping -6 <IPv6> [bytes [--mtu <1280–1500>]]"),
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
                            Ok(Outcome::NoData) => {
                                return one(tr(
                                    "The name has no IPv4 address (A record).",
                                    "У имени нет записи A с адресом IPv4.",
                                ));
                            }
                            Ok(Outcome::Truncated) => {
                                return one(tr(
                                    "DNS reply exceeds the virtual UDP limit.",
                                    "Ответ DNS не поместился в виртуальный UDP-пакет.",
                                ));
                            }
                            Ok(Outcome::Timeout) => {
                                return one(tr(
                                    "Virtual DNS request timed out.",
                                    "Время ожидания виртуального DNS истекло.",
                                ));
                            }
                            Err(Error::NoLease | Error::NoDnsOption) => {
                                return one(tr(
                                    "Acquire a DHCP address with a DNS server or configure static DNS first.",
                                    "Сначала получите адрес с DNS через DHCP или настройте DNS вручную.",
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
                let radio = project.wireless_client_available(id)
                    && workspace.wireless.access_point(project, id).is_some();
                let result = if radio {
                    match workspace
                        .wireless
                        .routed_cell(&workspace.leased_project(), id)
                    {
                        Ok(cell) => cell.echo(ip),
                        Err(error) => {
                            return vec![format!(
                                "{}: {error:?}",
                                tr("Radio route unavailable", "Маршрут Wi-Fi недоступен")
                            )];
                        }
                    }
                } else {
                    match crate::hsrp_ui::pc_echo(workspace, id, ip, locale) {
                        Err(message) => return one(message),
                        Ok(Some(result)) => result,
                        Ok(None) => {
                            let dhcp = workspace
                                .dhcp
                                .as_ref()
                                .filter(|(rev, _)| *rev == workspace.revision)
                                .map(|(_, service)| service);
                            let ospf = match ospf_v4(workspace, locale) {
                                Ok(value) => value,
                                Err(message) => return one(message),
                            };
                            let eigrp = match eigrp_v4(workspace, locale) {
                                Ok(value) => value,
                                Err(message) => return one(message),
                            };
                            if let Some(eigrp) = eigrp {
                                let sources = netlab_packet_core::eigrp::ProbeSources {
                                    ospf,
                                    rip: workspace.rip.as_ref(),
                                    dhcp,
                                };
                                eigrp.echo_with_sources(id, ip, sources)
                            } else if let Some(ospf) = ospf {
                                ospf.echo_v4_with_sources(id, ip, workspace.rip.as_ref(), dhcp)
                            } else if let Some(rip) = &workspace.rip {
                                rip.echo_with_dhcp(id, ip, dhcp)
                            } else if let Some(runtime) = dhcp {
                                runtime.echo(Endpoint { node: id, port: 0 }, ip)
                            } else {
                                netlab_packet_core::project_echo(
                                    &workspace.bridged_project(),
                                    id,
                                    ip,
                                )
                            }
                        }
                    }
                };
                match result {
                    Ok(report) => {
                        self.last_probe = Some(ProbeSnapshot {
                            revision: workspace.revision,
                            wireless_revision: workspace.wireless.revision(),
                            neighbor: report.neighbor,
                        });
                        self.last_ping_measurement = Some(report.rtt);
                        if let Some(rtt) = report.rtt {
                            let ttl =
                                report
                                    .trace
                                    .iter()
                                    .rev()
                                    .find_map(|event| match event.action {
                                        Action::Received {
                                            at,
                                            protocol: netlab_packet_core::Protocol::EchoReply,
                                            headers,
                                        } if at.node == id && headers.addresses().0 == ip => {
                                            headers.ipv4().map(|(ttl, _)| ttl)
                                        }
                                        _ => None,
                                    });
                            vec![reply_line(locale, ip, 32, rtt, ttl)]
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
                            let label = tr("Request timed out.", "Превышено время ожидания.");
                            vec![drop.map_or_else(
                                || label.into(),
                                |reason| format!("{label} ({reason:?})"),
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
            ["nslookup", kind, rest @ ..] if kind.starts_with("-type=") => {
                dns_prompt::run(&mut self.dns_cache, workspace, id, kind, rest, locale)
            }
            ["nslookup", input] => {
                dns_prompt::run_a(&mut self.dns_cache, workspace, id, input, locale)
            }
            _ => one(tr(
                "Unknown virtual command. Type help.",
                "Неизвестная виртуальная команда. Введите help.",
            )),
        }
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_dns_lab.rs"]
mod dns_aaaa_lab;

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Command, Medium};

    #[test]
    fn pc_prompt_keeps_duplicate_disconnected_networks_isolated() {
        let mut ws = Workspace::new();
        let mut pairs = Vec::new();
        for _ in 0..2 {
            assert!(ws.add(crate::Kind::Pc));
            let a = ws.selected.unwrap();
            assert!(ws.add(crate::Kind::Pc));
            let b = ws.selected.unwrap();
            let ends = [Endpoint { node: a, port: 0 }, Endpoint { node: b, port: 0 }];
            assert!(ws.change(Command::Connect {
                a: ends[0],
                b: ends[1],
                cable: Some(Medium::Copper)
            }));
            set_ip(&mut ws, a, "10.1.2.3/24").unwrap();
            set_ip(&mut ws, b, "10.1.2.4/24").unwrap();
            pairs.push((a, ends[1]));
        }
        let mut pc = ComputerDesktop::default();
        for &(node, _) in &pairs {
            let rows = pc.command(&mut ws, node, "ping -n 2 10.1.2.4", Locale::En);
            assert!(rows.last().unwrap().contains("Received: 2"), "{rows:?}");
            let trace = pc.command(&mut ws, node, "tracert -h 2 10.1.2.4", Locale::En);
            assert_eq!(trace.len(), 2);
            assert!(trace[0].contains("10.1.2.4"));
        }
        ws.topology.set_running_port(pairs[0].1, false).unwrap();
        let failed = pc.command(&mut ws, pairs[0].0, "ping -n 2 10.1.2.4", Locale::En);
        assert!(failed.last().unwrap().contains("Received: 0"));
        let trace = pc.command(&mut ws, pairs[0].0, "tracert -h 2 10.1.2.4", Locale::En);
        assert_eq!(
            trace,
            [
                " 1  *  Request timed out.",
                " 2  *  Request timed out.",
                "Destination not reached; maximum hops: 2."
            ]
        );
        let other = pc.command(&mut ws, pairs[1].0, "ping -n 2 10.1.2.4", Locale::En);
        assert!(other.last().unwrap().contains("Received: 2"));
    }

    #[test]
    fn pc_prompt_options_use_real_virtual_path_and_report_current_config() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let id = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Pc));
        let peer = ws.selected.unwrap();
        let a = Endpoint { node: id, port: 0 };
        let b = Endpoint {
            node: peer,
            port: 0,
        };
        assert!(ws.change(Command::Connect {
            a,
            b,
            cable: Some(Medium::Copper)
        }));
        set_ip(&mut ws, id, "10.1.2.3/24").unwrap();
        set_ip(&mut ws, peer, "10.1.2.4/24").unwrap();
        let before = ws.topology.clone();
        let mut pc = ComputerDesktop::default();
        let default = pc.command(&mut ws, id, "ping 10.1.2.4", Locale::En);
        assert_eq!(default.len(), 5);
        assert!(
            default[..4]
                .iter()
                .all(|line| line == "Reply from 10.1.2.4: bytes=32 time<1ms TTL=64"),
            "{default:?}"
        );
        assert_eq!(
            default[4],
            "Packets: Sent: 4, Received: 4, Lost: 0 (0% loss)"
        );
        let rows = pc.command(&mut ws, id, "ping -n 3 10.1.2.4", Locale::En);
        assert_eq!(
            rows.iter()
                .filter(|line| line.starts_with("Reply from 10.1.2.4"))
                .count(),
            3
        );
        assert!(rows.last().unwrap().contains("Received: 3"));
        let trace = pc.command(&mut ws, id, "traceroute -d -h 1 10.1.2.4", Locale::En);
        assert_eq!(trace.len(), 2);
        assert!(trace[0].contains("10.1.2.4"));
        assert!(
            pc.command(&mut ws, id, "route print -4", Locale::En)
                .iter()
                .any(|line| line.contains("10.1.2.0/24"))
        );
        assert!(
            pc.command(&mut ws, id, "ipconfig /all", Locale::En)
                .iter()
                .any(|line| line.contains("Subnet mask: 255.255.255.0"))
        );
        assert_eq!(ws.topology, before);
        ws.topology.set_running_port(b, false).unwrap();
        let blocked = pc.command(&mut ws, id, "ping -n 2 10.1.2.4", Locale::En);
        assert!(blocked.last().unwrap().contains("Received: 0"));
        let trace = pc.command(&mut ws, id, "tracert -h 2 10.1.2.4", Locale::En);
        assert_eq!(
            trace,
            [
                " 1  *  Request timed out.",
                " 2  *  Request timed out.",
                "Destination not reached; maximum hops: 2."
            ]
        );
        let invalid = pc.command(&mut ws, id, "ping -n 9999 10.1.2.4", Locale::En);
        assert_eq!(invalid.len(), 1);
        assert!(invalid[0].contains("1-20"));
    }

    #[test]
    fn desktop_launcher_renders_at_native_and_narrow_sizes() {
        for locale in [Locale::Ru, Locale::En] {
            for width in [355.0, 650.0] {
                let mut pc = ComputerDesktop::default();
                let context = egui::Context::default();
                let output = context.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 320.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            pc.launcher(ui, locale, None);
                        });
                    },
                );
                assert!(!output.shapes.is_empty());
                assert!(pc.tab == Tab::Home);
            }
        }
    }

    #[test]
    fn prompt_continuous_ping_sends_virtual_echo_and_interrupts() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        let id = workspace.selected.unwrap();
        assert!(workspace.add(crate::Kind::Pc));
        let peer = workspace.selected.unwrap();
        assert!(workspace.change(Command::Connect {
            a: Endpoint { node: id, port: 0 },
            b: Endpoint {
                node: peer,
                port: 0
            },
            cable: Some(Medium::Copper),
        }));
        set_ip(&mut workspace, id, "10.1.2.3/24").unwrap();
        set_ip(&mut workspace, peer, "10.1.2.4/24").unwrap();
        let before = workspace.topology.clone();
        let mut pc = ComputerDesktop::default();
        let ctx = egui::Context::default();
        let run = |pc: &mut ComputerDesktop, ws: &mut Workspace, events| {
            let _ = ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| pc.show_prompt(ui, ws, id, Locale::En));
                },
            );
        };
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        run(&mut pc, &mut workspace, vec![]);
        pc.input = "ping -t 10.1.2.4".into();
        run(
            &mut pc,
            &mut workspace,
            vec![key(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert!(pc.continuous_ping.is_some());
        assert!(
            pc.history
                .iter()
                .any(|line| line.starts_with("Reply from 10.1.2.4"))
        );
        pc.continuous_ping.as_mut().unwrap().1 = std::time::Instant::now();
        let previous = pc.history.len();
        run(&mut pc, &mut workspace, vec![]);
        assert_eq!(pc.history.len(), previous + 1);
        run(
            &mut pc,
            &mut workspace,
            vec![key(egui::Key::C, egui::Modifiers::CTRL)],
        );
        assert!(pc.continuous_ping.is_none());
        assert!(pc.history.iter().any(|line| line.ends_with("^C")));
        assert_eq!(
            pc.history.back().unwrap(),
            "Packets: Sent: 2, Received: 2, Lost: 0 (0% loss)"
        );
        let stopped = pc.history.len();
        run(&mut pc, &mut workspace, vec![]);
        assert_eq!(pc.history.len(), stopped);
        assert_eq!(workspace.topology, before);
    }

    #[test]
    fn pc_ip_configuration_scrolls_below_a_short_viewport() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(crate::Kind::Pc));
        let id = workspace.selected.unwrap();
        for locale in [Locale::Ru, Locale::En] {
            let mut pc = ComputerDesktop::default();
            let context = egui::Context::default();
            let mut scroll_id = None;
            for second_frame in [false, true] {
                let _ = context.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(355.0, 130.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            if let Some(scroll_id) = scroll_id {
                                let mut state =
                                    egui::scroll_area::State::load(ctx, scroll_id).unwrap();
                                state.offset.y = 35.0;
                                state.store(ctx, scroll_id);
                            }
                            let shown = pc.show_ip_tab(ui, &mut workspace, id, locale);
                            assert!(shown.content_size.y > shown.inner_rect.height());
                            assert!(shown.inner_rect.bottom() <= 130.0);
                            if second_frame {
                                assert!(shown.state.offset.y > 0.0);
                            }
                            scroll_id = Some(shown.id);
                        });
                    },
                );
            }
        }
    }

    #[test]
    fn direct_console_cable_requires_line_and_enable_passwords() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Router));
        let router = ws.selected.unwrap();
        let mut setup = netlab_device_cli::Session::default();
        for command in [
            "enable",
            "configure terminal",
            "enable password test-enable",
            "line con 0",
            "password test-console",
            "login",
            "end",
        ] {
            setup.execute(&mut ws.topology, router, command).unwrap();
        }
        assert!(ws.change(Command::Connect {
            a: Endpoint { node: pc, port: 1 },
            b: Endpoint {
                node: router,
                port: 4
            },
            cable: Some(Medium::Console)
        }));
        let mut desktop = ComputerDesktop::default();
        let ctx = egui::Context::default();
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desktop.console_ui(ui, &mut ws, pc, Locale::En, None);
            });
        });
        let terminal = &mut desktop.console.as_mut().unwrap().terminal;
        assert!(terminal.session.secret_input());
        for command in ["wrong", "test-console"] {
            terminal.input = command.into();
            terminal.execute(&mut ws, router, Locale::En, None);
        }
        assert_eq!(terminal.session.mode(), netlab_device_cli::Mode::User);
        terminal.input = "enable".into();
        terminal.execute(&mut ws, router, Locale::En, None);
        assert!(terminal.session.secret_input());
        terminal.input = "test-enable".into();
        terminal.execute(&mut ws, router, Locale::En, None);
        assert_eq!(terminal.session.mode(), netlab_device_cli::Mode::Privileged);
        assert!(
            terminal
                .transcript
                .iter()
                .all(|line| !line.contains("test-console") && !line.contains("test-enable"))
        );
        // The authenticated cable session does not elevate the local CLI tab.
        assert!(
            ws.local_console
                .session(&ws.topology, router)
                .secret_input()
        );
    }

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
            term.execute(&mut workspace, router, Locale::En, None);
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
    fn nslookup_aaaa_uses_routed_static_or_dhcp_ipv4_without_touching_project() {
        use std::io::Cursor;
        for automatic in [false, true] {
            let (project, [pc, dns]) = dns_aaaa_lab::build(true, true, automatic);
            let archive =
                netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
            let mut workspace = Workspace::new();
            workspace.topology = netlab_project_format::read_from(archive).unwrap().project;
            let mut app = ComputerDesktop::default();
            let id = pc.port.node;
            let via = format!(
                "nslookup -type=AAAA {} {}",
                dns_aaaa_lab::DUAL_NAME,
                dns_aaaa_lab::DNS_ADDRESS
            );
            let default = format!("nslookup -type=AAAA {}", dns_aaaa_lab::DUAL_NAME);
            let expected = [
                "lab.example: 2001:db8::8 · TTL 60",
                "lab.example: 2001:db8::9 · TTL 60",
            ];
            if automatic {
                assert!(app.command(&mut workspace, id, &via, Locale::En)[0].contains("acquire"));
                workspace.acquire_ipv4(id).unwrap();
                assert!(workspace.topology.host_ipv4(id, false).is_none());
                assert_eq!(
                    app.command(&mut workspace, id, &default, Locale::En),
                    expected
                );
            } else {
                assert!(
                    app.command(&mut workspace, id, &default, Locale::En)[0].contains("explicitly")
                );
            }
            let mut via_expected = expected.to_vec();
            if automatic {
                via_expected.push("Source: virtual DNS cache.");
            }
            assert_eq!(
                app.command(&mut workspace, id, &via, Locale::En),
                via_expected
            );
            let other = format!(
                "nslookup -type=AAAA {} {}",
                dns_aaaa_lab::A_ONLY,
                dns.address
            );
            assert!(
                app.command(&mut workspace, id, &other, Locale::Ru)[0].contains("нет записи AAAA")
            );
            let missing = format!("nslookup -type=AAAA absent.example {}", dns.address);
            assert_eq!(
                app.command(&mut workspace, id, &missing, Locale::En),
                ["NXDOMAIN: absent.example"]
            );
            let outside = format!(
                "nslookup -type=AAAA {} 192.0.2.222",
                dns_aaaa_lab::DUAL_NAME
            );
            assert!(app.command(&mut workspace, id, &outside, Locale::En)[0].contains("timed out"));
            assert_eq!(workspace.topology, project);
        }
    }

    #[test]
    fn nslookup_cname_queries_only_the_requested_alias_on_the_routed_virtual_server() {
        use netlab_topology::dns::{AliasRecord, Name};
        use std::io::Cursor;
        for (automatic, route_back) in [(false, true), (true, true), (false, false)] {
            let (mut project, [pc, dns]) = dns_aaaa_lab::build(true, route_back, automatic);
            let mut config = project.dns_config(dns.port.node, false).unwrap().clone();
            for (owner, target, ttl) in [
                ("portal.example", "login.example", 90),
                ("login.example", "lab.example", 120),
            ] {
                assert!(config.zone.put_alias(
                    Name::parse(owner).unwrap(),
                    AliasRecord {
                        target: Name::parse(target).unwrap(),
                        ttl
                    },
                ));
            }
            project
                .set_running_dns_config(dns.port.node, Some(config))
                .unwrap();
            let archive =
                netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
            let mut workspace = Workspace::new();
            workspace.topology = netlab_project_format::read_from(archive).unwrap().project;
            let mut app = ComputerDesktop::default();
            let id = pc.port.node;
            if automatic {
                assert!(
                    app.command(
                        &mut workspace,
                        id,
                        "nslookup -type=CNAME portal.example",
                        Locale::En
                    )[0]
                    .contains("acquire")
                );
                workspace.acquire_ipv4(id).unwrap();
            }
            let mut query = |line: &str, locale| app.command(&mut workspace, id, line, locale);
            let suffix = if automatic {
                String::new()
            } else {
                format!(" {}", dns.address)
            };
            let mut ask =
                |name, locale| query(&format!("nslookup -type=CNAME {name}{suffix}"), locale);
            if route_back {
                assert_eq!(
                    ask("portal.example", Locale::En),
                    ["portal.example → login.example · TTL 90"],
                );
                assert!(ask("lab.example", Locale::Ru)[0].contains("нет записи CNAME"));
                assert_eq!(
                    ask("absent.example", Locale::En),
                    ["NXDOMAIN: absent.example"]
                );
            } else {
                assert!(ask("portal.example", Locale::En)[0].contains("timed out"));
            }
            assert_eq!(workspace.topology, project);
        }
    }

    #[test]
    fn typed_dns_queries_read_reopened_virtual_zones_on_static_and_dhcp_routes() {
        use netlab_packet_core::dns::{ExtraData, Name};
        use std::io::Cursor;
        let name = |s: &str| Name::parse(s).unwrap();
        for (automatic, enabled, return_path) in [
            (false, true, true),
            (true, true, true),
            (false, false, true),
            (false, true, false),
        ] {
            let (mut project, [pc, dns]) = dns_aaaa_lab::build(enabled, return_path, automatic);
            let mut config = project.dns_config(dns.port.node, false).unwrap().clone();
            for (owner, data) in [
                (
                    "lab.example",
                    ExtraData::Mx {
                        preference: 10,
                        exchange: name("mail.example"),
                    },
                ),
                ("lab.example", ExtraData::Ns(name("names.example"))),
                (
                    "30.100.51.198.in-addr.arpa",
                    ExtraData::Ptr(name("names.example")),
                ),
                ("lab.example", ExtraData::Txt("зона NetLab".into())),
            ] {
                assert!(config.zone.insert_extra(name(owner), data, 37));
            }
            project
                .set_running_dns_config(dns.port.node, Some(config))
                .unwrap();
            let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
            let mut workspace = Workspace::new();
            workspace.topology = netlab_project_format::read_from(bytes).unwrap().project;
            let mut desktop = ComputerDesktop::default();
            let id = pc.port.node;
            if automatic {
                workspace.acquire_ipv4(id).unwrap();
            }
            let suffix = if automatic {
                String::new()
            } else {
                format!(" {}", dns.address)
            };
            for (kind, input, expected) in [
                (
                    "MX",
                    "LAB.EXAMPLE.",
                    "lab.example: MX 10 mail.example · TTL 37",
                ),
                (
                    "NS",
                    "lab.example",
                    "lab.example: NS names.example · TTL 37",
                ),
                (
                    "PTR",
                    "198.51.100.30",
                    "30.100.51.198.in-addr.arpa: PTR names.example · TTL 37",
                ),
                (
                    "PTR",
                    "30.100.51.198.in-addr.arpa",
                    "30.100.51.198.in-addr.arpa: PTR names.example · TTL 37",
                ),
                (
                    "TXT",
                    "lab.example",
                    r#"lab.example: TXT "зона NetLab" · TTL 37"#,
                ),
            ] {
                let command = format!("nslookup -type={kind} {input}{suffix}");
                let result = desktop.command(&mut workspace, id, &command, Locale::En);
                if enabled && return_path {
                    if kind == "PTR" && input != "198.51.100.30" {
                        assert_eq!(result, [expected, "Source: virtual DNS cache."]);
                    } else {
                        assert_eq!(result, [expected]);
                    }
                } else {
                    assert_eq!(result, ["Virtual DNS request timed out."]);
                }
            }
            if enabled && return_path {
                assert_eq!(
                    desktop.command(
                        &mut workspace,
                        id,
                        &format!("nslookup -type=MX legacy.example{suffix}"),
                        Locale::Ru
                    ),
                    ["У имени нет записи MX."],
                );
                assert_eq!(
                    desktop.command(
                        &mut workspace,
                        id,
                        &format!("nslookup -type=TXT absent.example{suffix}"),
                        Locale::En
                    ),
                    ["NXDOMAIN: absent.example"],
                );
            }
            assert_eq!(workspace.topology, project);
        }
    }

    #[test]
    fn virtual_dns_cache_expires_flushes_and_respects_resolver_and_project_changes() {
        use netlab_packet_core::dns::{AliasRecord, ExtraData, Name};
        use std::io::Cursor;
        let name = |s: &str| Name::parse(s).unwrap();
        let (mut project, [pc, dns]) = dns_aaaa_lab::build(true, true, true);
        let id = pc.port.node;
        let server = dns.port.node;
        let mut config = project.dns_config(server, false).unwrap().clone();
        assert!(config.zone.put_alias(
            name("portal.example"),
            AliasRecord {
                target: name("lab.example"),
                ttl: 30
            },
        ));
        assert!(
            config
                .zone
                .insert_extra(name("lab.example"), ExtraData::Txt("zero".into()), 0)
        );
        project
            .set_running_dns_config(server, Some(config))
            .unwrap();
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut ws = Workspace::new();
        ws.topology = netlab_project_format::read_from(bytes).unwrap().project;
        let mut desktop = ComputerDesktop::default();
        const LOOKUP: &str = "nslookup -type=CNAME portal.example";
        const HIT: &str = "Source: virtual DNS cache.";
        const FRESH: &str = "portal.example → lab.example · TTL 30";
        assert!(desktop.command(&mut ws, id, LOOKUP, Locale::En)[0].contains("acquire"));
        ws.acquire_ipv4(id).unwrap();
        assert_eq!(desktop.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        assert_eq!(
            desktop.command(
                &mut ws,
                id,
                &format!("nslookup -type=CNAME PORTAL.EXAMPLE. {}", dns.address),
                Locale::En
            ),
            [FRESH, HIT]
        );
        assert!(
            desktop.command(
                &mut ws,
                id,
                "nslookup -type=CNAME portal.example 192.0.2.222",
                Locale::En
            )[0]
            .contains("timed out")
        );
        assert_eq!(
            desktop.command(&mut ws, id, "dns-time 29", Locale::En),
            ["Virtual DNS clock: 29 s"]
        );
        for _ in 0..2 {
            assert_eq!(
                desktop.command(&mut ws, id, LOOKUP, Locale::En),
                ["portal.example → lab.example · TTL 1", HIT]
            );
        }
        desktop.command(&mut ws, id, "dns-time 1", Locale::En);
        assert_eq!(desktop.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        for _ in 0..2 {
            let txt = desktop.command(&mut ws, id, "nslookup -type=TXT lab.example", Locale::En);
            assert_eq!(txt, [r#"lab.example: TXT "zero" · TTL 0"#]);
        }
        desktop.command(&mut ws, id, "ipconfig /flushdns", Locale::En);
        assert_eq!(desktop.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        assert_eq!(
            desktop.command(&mut ws, id, LOOKUP, Locale::Ru),
            [FRESH, "Источник: кеш виртуального DNS."]
        );

        ws.release_ipv4(id).unwrap();
        assert!(desktop.command(&mut ws, id, LOOKUP, Locale::En)[0].contains("acquire"));
        ws.acquire_ipv4(id).unwrap();
        assert_eq!(desktop.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        let previous = ws.topology.clone();
        let mut disabled = ws.topology.dns_config(server, false).unwrap().clone();
        disabled.enabled = false;
        ws.topology
            .set_running_dns_config(server, Some(disabled))
            .unwrap();
        ws.record_history(previous);
        ws.acquire_ipv4(id).unwrap();
        assert_eq!(
            desktop.command(&mut ws, id, LOOKUP, Locale::En),
            ["Virtual DNS request timed out."]
        );
        assert!(ws.history(false));
        ws.acquire_ipv4(id).unwrap();
        assert_eq!(desktop.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        assert_eq!(ws.topology, project);
        let mut reopened = ComputerDesktop::default();
        assert_eq!(reopened.command(&mut ws, id, LOOKUP, Locale::En), [FRESH]);
        assert_eq!(
            reopened.command(&mut ws, id, "dns-time", Locale::En),
            ["Virtual DNS clock: 0 s"]
        );
    }

    #[test]
    fn address_cache_expires_at_the_shortest_alias_ttl_after_cold_cnl_open() {
        use netlab_packet_core::dns::{AliasRecord, Name};
        use std::io::Cursor;
        let name = |s: &str| Name::parse(s).unwrap();
        let (mut project, [pc, dns]) = dns_aaaa_lab::build(true, true, true);
        let id = pc.port.node;
        let server = dns.port.node;
        let mut config = project.dns_config(server, false).unwrap().clone();
        for (alias, target, ttl) in [
            ("portal.example", "inner.example", 10),
            ("inner.example", "lab.example", 3),
            ("zero.example", "lab.example", 0),
        ] {
            assert!(config.zone.put_alias(
                name(alias),
                AliasRecord {
                    target: name(target),
                    ttl
                }
            ));
        }
        project
            .set_running_dns_config(server, Some(config))
            .unwrap();
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut ws = Workspace::new();
        ws.topology = netlab_project_format::read_from(archive).unwrap().project;
        let mut pc_window = ComputerDesktop::default();
        const A: &str = "nslookup portal.example";
        const HIT: &str = "Source: virtual DNS cache.";
        let aaaa = format!("nslookup -type=AAAA portal.example {}", dns.address);
        let zero = format!("nslookup -type=AAAA zero.example {}", dns.address);
        assert!(pc_window.command(&mut ws, id, A, Locale::En)[0].contains("Acquire a DHCP"));
        ws.acquire_ipv4(id).unwrap();
        let mut run = |cmd| pc_window.command(&mut ws, id, cmd, Locale::En);
        assert_eq!(run(A), ["portal.example: 198.51.100.30 · TTL 30"]);
        assert_eq!(run(A), ["portal.example: 198.51.100.30 · TTL 3", HIT]);
        let fresh_aaaa = [
            "portal.example: 2001:db8::8 · TTL 60",
            "portal.example: 2001:db8::9 · TTL 60",
        ];
        assert_eq!(run(&aaaa), fresh_aaaa);
        assert_eq!(run("dns-time 2"), ["Virtual DNS clock: 2 s"]);
        for _ in 0..2 {
            assert_eq!(run(A), ["portal.example: 198.51.100.30 · TTL 1", HIT]);
            assert_eq!(
                run(&aaaa),
                [
                    "portal.example: 2001:db8::8 · TTL 1",
                    "portal.example: 2001:db8::9 · TTL 1",
                    HIT
                ]
            );
            assert_eq!(
                run("nslookup zero.example"),
                ["zero.example: 198.51.100.30 · TTL 30"]
            );
            assert_eq!(
                run(&zero),
                [
                    "zero.example: 2001:db8::8 · TTL 60",
                    "zero.example: 2001:db8::9 · TTL 60"
                ]
            );
        }
        run("dns-time 1");
        assert_eq!(run(A), ["portal.example: 198.51.100.30 · TTL 30"]);
        assert_eq!(run(&aaaa), fresh_aaaa);
        run("ipconfig /flushdns");
        assert_eq!(run(A), ["portal.example: 198.51.100.30 · TTL 30"]);
        assert_eq!(run(&aaaa), fresh_aaaa);
        let mut reopened = ComputerDesktop::default();
        assert_eq!(reopened.command(&mut ws, id, &aaaa, Locale::En), fresh_aaaa);
        assert_eq!(ws.topology, project);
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
    fn host_slaac_mode_and_manual_settings_change_in_one_undo_step() {
        let mut ws = Workspace::new();
        for kind in [crate::Kind::Pc, crate::Kind::Server] {
            assert!(ws.add(kind));
            let node = ws.selected.unwrap();
            let at = Endpoint { node, port: 0 };
            let marker = ws.undo.len();
            let initial = ws.topology.clone();
            assert!(
                set_ipv6_configuration(&mut ws, at, "2001:db8::11/64", "", "ff02::1", true)
                    .is_err()
            );
            assert_eq!(ws.topology, initial);
            assert_eq!(ws.undo.len(), marker);
            set_ipv6_configuration(
                &mut ws,
                at,
                "2001:db8::11/64",
                "fe80::11/64",
                "fe80::1",
                true,
            )
            .unwrap();
            assert_eq!(ws.undo.len(), marker + 1);
            assert_eq!(
                ws.topology.ipv6_discovery(at, false),
                Some(Discovery::Automatic {})
            );
            assert_eq!(ws.topology.ipv6_discovery(at, true), None);
            let configured = ws.topology.clone();
            assert!(ws.history(false));
            assert_eq!(ws.topology, initial);
            assert!(ws.history(true));
            let archive =
                netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                    .unwrap();
            assert_eq!(
                netlab_project_format::read_from(archive).unwrap().project,
                configured
            );
            let manual = ws.topology.interface_ipv6(at, false);
            let gateway = ws.topology.ipv6_gateway(node, false);
            set_ipv6_configuration(
                &mut ws,
                at,
                "2001:db8::11/64",
                "fe80::11/64",
                "fe80::1",
                false,
            )
            .unwrap();
            assert_eq!(ws.topology.interface_ipv6(at, false), manual);
            assert_eq!(ws.topology.ipv6_gateway(node, false), gateway);
            assert_eq!(ws.topology.ipv6_discovery(at, false), None);
        }
    }

    #[test]
    fn virtual_commands_use_learned_addresses_until_expiry() {
        use netlab_topology::ipv6::{AdvertisedPrefix, Network};
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let client = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Pc));
        let peer = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Router));
        let router = ws.selected.unwrap();
        let at = |node, port| Endpoint { node, port };
        for (port, (id, number)) in [(client, 1), (peer, 2)].into_iter().enumerate() {
            let router_port = at(router, port.try_into().unwrap());
            assert!(ws.change(Command::Connect {
                a: at(id, 0),
                b: router_port,
                cable: Some(Medium::Copper),
            }));
            ws.topology
                .set_running_interface_ipv6(
                    router_port,
                    InterfaceV6::new(
                        parse_ipv6_field(&format!("2001:db8:{number}::1/64"), false).unwrap(),
                        parse_ipv6_field(&format!("fe80::{number}/64"), true).unwrap(),
                    ),
                )
                .unwrap();
        }
        set_ipv6_configuration(&mut ws, at(client, 0), "", "", "", true).unwrap();
        set_ipv6_configuration(
            &mut ws,
            at(peer, 0),
            "2001:db8:2::b/64",
            "fe80::b/64",
            "fe80::2",
            false,
        )
        .unwrap();
        ws.topology
            .set_running_ipv6_discovery(
                at(router, 0),
                Some(Discovery::Advertise {
                    router_lifetime_seconds: 4,
                    prefix: Some(AdvertisedPrefix {
                        network: Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
                        on_link: true,
                        autonomous: true,
                        valid_seconds: 8,
                        preferred_seconds: 4,
                    }),
                }),
            )
            .unwrap();
        let before = ws.topology.clone();
        let mut a = ComputerDesktop::default();
        let mut b = ComputerDesktop::default();
        assert!(
            !a.command(&mut ws, client, "ping -6 2001:db8:2::b", Locale::En)[0]
                .starts_with("Reply from")
        );
        ws.ipv6_host.acquire(&ws.topology, at(client, 0)).unwrap();
        let (snapshot, now) = ws.ipv6_host.active(at(client, 0)).unwrap();
        let ip = snapshot.address_at(now).unwrap().address();
        assert!(
            a.command(&mut ws, client, "ipconfig", Locale::En)
                .iter()
                .any(|line| line == &format!("IPv6: {ip}/64 (SLAAC)"))
        );
        assert!(
            a.command(&mut ws, client, "ping -6 2001:db8:2::b", Locale::En)[0]
                .starts_with("Reply from")
        );
        let trace = a.command(&mut ws, client, "tracert -6 2001:db8:2::b", Locale::En);
        assert!(trace.iter().any(|line| line.contains("2001:db8:1::1")));
        assert!(trace.iter().any(|line| line.contains("2001:db8:2::b")));
        let reverse = format!("ping -6 {ip}");
        assert!(b.command(&mut ws, peer, &reverse, Locale::En)[0].starts_with("Reply from"));
        ws.ipv6_host.advance();
        assert!(!b.command(&mut ws, peer, &reverse, Locale::En)[0].starts_with("Reply from"));
        assert!(
            !a.command(&mut ws, client, "ipconfig", Locale::En)
                .iter()
                .any(|line| line.contains(&ip.to_string()))
        );
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn ipv6_host_gateway_and_routed_ping_survive_open_and_undo() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let a = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Server));
        let b = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Router));
        let router = ws.selected.unwrap();
        let at = |node, port| Endpoint { node, port };
        for (port, (host, source, address)) in [
            (a, "2001:db8:1::a/64", "2001:db8:1::1/64"),
            (b, "2001:db8:2::b/64", "2001:db8:2::1/64"),
        ]
        .into_iter()
        .enumerate()
        {
            let router_port = at(router, port.try_into().unwrap());
            assert!(ws.change(Command::Connect {
                a: at(host, 0),
                b: router_port,
                cable: Some(Medium::Copper),
            }));
            ws.topology
                .set_running_interface_ipv6(
                    router_port,
                    InterfaceV6::new(
                        parse_ipv6_field(address, false).unwrap(),
                        parse_ipv6_field("fe80::1/64", true).unwrap(),
                    ),
                )
                .unwrap();
            let marker = ws.undo.len();
            let before = ws.topology.clone();
            assert_eq!(
                set_ipv6_configuration(
                    &mut ws,
                    at(host, 0),
                    source,
                    "fe80::2/64",
                    "ff02::1",
                    false
                ),
                Err(Ipv6ConfigError::Gateway)
            );
            assert_eq!(ws.topology, before);
            assert_eq!(ws.undo.len(), marker);
            set_ipv6_configuration(&mut ws, at(host, 0), source, "fe80::2/64", "fe80::1", false)
                .unwrap();
            assert_eq!(ws.undo.len(), marker + 1);
            let applied = ws.topology.clone();
            assert!(ws.history(false));
            assert_eq!(ws.topology, before);
            assert!(ws.history(true));
            assert_eq!(ws.topology, applied);
        }
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let mut reopened = Workspace::new();
        reopened.topology = netlab_project_format::read_from(archive).unwrap().project;
        let mut view = ComputerDesktop::default();
        assert!(
            view.command(&mut reopened, a, "ipconfig", Locale::En)
                .iter()
                .any(|line| line == "Default IPv6 gateway: fe80::1")
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 2001:db8:2::b", Locale::Ru),
            [
                "Ответ от 2001:db8:2::b: байт=32 время=1.0мс",
                "Ответ от 2001:db8:2::b: байт=32 время=1.0мс",
                "Ответ от 2001:db8:2::b: байт=32 время=1.0мс",
                "Ответ от 2001:db8:2::b: байт=32 время=1.0мс",
                "Пакеты: Отправлено: 4, Получено: 4, Потеряно: 0 (0% потерь)"
            ]
        );
        let trace = view.command(&mut reopened, a, "tracert -6 2001:db8:2::b", Locale::En);
        assert!(trace[0].contains("2001:db8:1::1") && trace[0].contains("ms"));
        assert!(trace[1].contains("2001:db8:2::b") && trace[1].contains("1.0 ms"));
        assert_eq!(trace.last().unwrap(), "Trace complete.");
        assert_eq!(
            view.command(&mut reopened, a, "tracert -6 example.com", Locale::En),
            ["Enter a numeric unicast IPv6 address."]
        );
        let port = at(router, 1);
        let old = reopened.topology.copper_settings(port, false).unwrap();
        reopened
            .topology
            .set_running_copper(port, netlab_topology::CopperSettings { mtu: 1280, ..old })
            .unwrap();
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 2001:db8:2::b 1233", Locale::En),
            ["IPv6 error from 2001:db8:1::1: Packet too big (MTU 1280)."]
        );
        let ipv6_ping = "ping -6 2001:db8:2::b 1300 --mtu 1280";
        let archive_bytes = |topology: &netlab_topology::Project| {
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), topology)
                .unwrap()
                .into_inner()
        };
        let snapshot = archive_bytes(&reopened.topology);
        assert!(
            view.command(&mut reopened, a, ipv6_ping, Locale::En)[0]
                .starts_with("Reply from 2001:db8:2::b:")
        );
        assert_eq!(archive_bytes(&reopened.topology), snapshot);
        assert_eq!(
            view.command(
                &mut reopened,
                a,
                "ping -6 2001:db8:2::b 1300 --mtu 1279",
                Locale::Ru
            ),
            ["Введите известный MTU пути: 1280–1500."]
        );
        assert_eq!(
            view.command(
                &mut reopened,
                a,
                "ping -6 2001:db8:2::b 1300 --mtu 1500",
                Locale::En
            ),
            ["IPv6 error from 2001:db8:1::1: Packet too big (MTU 1280)."]
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 2001:db8:2::b 99999", Locale::En),
            ["Enter payload bytes in the range 0–1452."]
        );
        set_ipv6_configuration(
            &mut reopened,
            at(b, 0),
            "2001:db8:2::b/64",
            "fe80::2/64",
            "",
            false,
        )
        .unwrap();
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 2001:db8:2::b", Locale::En),
            [
                "No IPv6 Echo Reply. Check the destination and return route.",
                "No IPv6 Echo Reply. Check the destination and return route.",
                "No IPv6 Echo Reply. Check the destination and return route.",
                "No IPv6 Echo Reply. Check the destination and return route.",
                "Packets: Sent: 4, Received: 0, Lost: 4 (100% loss)"
            ]
        );
        assert_eq!(
            view.command(&mut reopened, a, ipv6_ping, Locale::En),
            ["No IPv6 Echo Reply. Check the destination and return route."]
        );
    }

    #[test]
    fn ipv6_ping_crosses_saved_switch_without_ipv4() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let a = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Server));
        let b = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Switch));
        let switch = ws.selected.unwrap();
        let at = |node, port| Endpoint { node, port };
        for (port, node) in [a, b].into_iter().enumerate() {
            assert!(ws.change(Command::Connect {
                a: at(node, 0),
                b: at(switch, port.try_into().unwrap()),
                cable: Some(Medium::Copper),
            }));
        }
        set_ipv6(&mut ws, at(a, 0), "2001:db8:5::a/64", "").unwrap();
        set_ipv6(&mut ws, at(b, 0), "2001:db8:5::b/64", "").unwrap();
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let mut reopened = Workspace::new();
        reopened.topology = netlab_project_format::read_from(archive).unwrap().project;
        let mut view = ComputerDesktop::default();
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 2001:db8:5::b", Locale::En),
            [
                "Reply from 2001:db8:5::b: bytes=32 time<1ms",
                "Reply from 2001:db8:5::b: bytes=32 time<1ms",
                "Reply from 2001:db8:5::b: bytes=32 time<1ms",
                "Reply from 2001:db8:5::b: bytes=32 time<1ms",
                "Packets: Sent: 4, Received: 4, Lost: 0 (0% loss)"
            ]
        );
        assert!(reopened.topology.host_ipv4(a, false).is_none());
    }

    #[test]
    fn pc_ipv6_commands_round_trip_with_atomic_configuration_and_no_dns_fallback() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Pc));
        let a = ws.selected.unwrap();
        assert!(ws.add(crate::Kind::Server));
        let b = ws.selected.unwrap();
        let ends = [Endpoint { node: a, port: 0 }, Endpoint { node: b, port: 0 }];
        assert!(ws.change(Command::Connect {
            a: ends[0],
            b: ends[1],
            cable: Some(Medium::Copper)
        }));
        set_ipv6(&mut ws, ends[0], "2001:db8::a/64", "fe80::a/64").unwrap();
        set_ipv6(&mut ws, ends[1], "2001:db8::b/64", "fe80::b/64").unwrap();
        let undo_mark = ws.undo.len();
        let before = ws.topology.clone();
        assert_eq!(
            set_ipv6(&mut ws, ends[0], "2001:db8::c/64", "fe80::bad/80"),
            Err(Ipv6ConfigError::LinkLocal)
        );
        assert_eq!(ws.topology, before);
        assert_eq!(ws.undo.len(), undo_mark);
        assert_eq!(
            set_ipv6(&mut ws, ends[0], "::ffff:192.0.2.1/96", ""),
            Err(Ipv6ConfigError::Unicast)
        );
        set_ipv6(&mut ws, ends[0], "", "").unwrap();
        assert_eq!(ws.topology.interface_ipv6(ends[0], false), None);
        assert_eq!(ws.undo.len(), undo_mark + 1);
        assert!(ws.history(false));
        assert_eq!(ws.topology, before);
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let mut reopened = Workspace::new();
        reopened.topology = netlab_project_format::read_from(archive).unwrap().project;
        let mut view = ComputerDesktop::default();
        assert!(
            view.command(&mut reopened, a, "ipconfig", Locale::En)
                .iter()
                .any(|line| line == "IPv6: 2001:db8::a/64")
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 fe80::b", Locale::En),
            [
                "Reply from fe80::b: bytes=32 time<1ms",
                "Reply from fe80::b: bytes=32 time<1ms",
                "Reply from fe80::b: bytes=32 time<1ms",
                "Reply from fe80::b: bytes=32 time<1ms",
                "Packets: Sent: 4, Received: 4, Lost: 0 (0% loss)"
            ]
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping 2001:DB8::B", Locale::Ru),
            [
                "Ответ от 2001:db8::b: байт=32 время<1мс",
                "Ответ от 2001:db8::b: байт=32 время<1мс",
                "Ответ от 2001:db8::b: байт=32 время<1мс",
                "Ответ от 2001:db8::b: байт=32 время<1мс",
                "Пакеты: Отправлено: 4, Получено: 4, Потеряно: 0 (0% потерь)"
            ]
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping -6 example.com", Locale::En),
            ["Enter a numeric IPv6 address."]
        );
        assert_eq!(
            view.command(&mut reopened, a, "ping fe80:::b", Locale::En),
            ["Enter a numeric IPv6 address."]
        );
        reopened.topology.set_running_port(ends[1], false).unwrap();
        assert!(
            view.command(&mut reopened, a, "ping -6 fe80::b", Locale::Ru)[0]
                .starts_with("Нет ответа IPv6")
        );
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
                .starts_with("Request timed out.")
        );
        assert!(workspace.history(false));
        assert!(pc.command(&mut workspace, a, "ping 10.1.2.4", Locale::En)[0].starts_with("Reply"));
        let other = ComputerDesktop::default();
        assert!(other.last_probe.is_none());
    }
}
