use crate::{ConfigDraft, Endpoint, Locale, NodeId, Profile, Text, Workspace, egui};
use netlab_packet_core::{Action, DhcpAddress, DhcpReport, DhcpSession, Drop, UdpBinding, dns};
use netlab_topology::{DhcpPool, DnsConfig, DnsName, DnsRecord};
use std::{net::Ipv4Addr, num::NonZeroU16};

const MAX_INTERACTIVE_NODES: usize = 64;

pub(crate) fn label(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if matches!(locale, Locale::Ru) { ru } else { en }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DhcpProblem {
    NoLease,
    NoService,
    ManyServices,
    InvalidService,
    TooLarge,
    NotDelivered(Drop),
}

impl DhcpProblem {
    pub(crate) fn message(self, locale: Locale) -> String {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::NoLease => tr("No active DHCP lease.", "Нет действующей аренды DHCP.").into(),
            Self::NoService => {
                tr("No DHCP service configured.", "Служба DHCP не настроена.").into()
            }
            Self::ManyServices => tr(
                "Enable only one DHCP pool in this lab.",
                "На этой схеме пока можно включить только один пул DHCP.",
            )
            .into(),
            Self::InvalidService => tr(
                "Check the service address, prefix and client mode.",
                "Проверьте адрес службы, префикс и режим ПК.",
            )
            .into(),
            Self::TooLarge => tr(
                "Interactive DHCP supports up to 64 devices for now.",
                "Интерактивный DHCP пока поддерживает до 64 устройств.",
            )
            .into(),
            Self::NotDelivered(reason) => format!(
                "{} · {reason:?}",
                tr("No DHCP address received", "Не удалось получить адрес DHCP")
            ),
        }
    }
}

impl Workspace {
    pub(crate) fn dhcp_address(&self, id: NodeId) -> Option<DhcpAddress> {
        let (revision, runtime) = self.dhcp.as_ref()?;
        (*revision == self.revision).then(|| runtime.address(Endpoint { node: id, port: 0 }))?
    }

    pub(crate) fn lookup_dns(
        &self,
        id: NodeId,
        name: &DnsName,
    ) -> Result<dns::Outcome, dns::Error> {
        let (_, runtime) = self
            .dhcp
            .as_ref()
            .filter(|(revision, _)| *revision == self.revision)
            .ok_or(dns::Error::NoLease)?;
        runtime
            .resolve(
                UdpBinding {
                    host: Endpoint { node: id, port: 0 },
                    port: NonZeroU16::new(53000).unwrap(),
                },
                name,
                1,
            )
            .map(|report| report.outcome)
    }

    fn set_dns(&mut self, id: NodeId, config: DnsConfig) -> bool {
        let previous = self.topology.clone();
        if self
            .topology
            .set_running_dns_config(id, Some(config.clone()))
            .is_err()
        {
            return false;
        }
        if previous != self.topology {
            self.record_history(previous);
            if let Some((revision, runtime)) = &mut self.dhcp {
                if runtime.refresh_dns_config(id, Some(config)).is_ok() {
                    *revision = self.revision;
                } else {
                    self.dhcp = None;
                }
            }
        }
        true
    }

    pub(crate) fn auto_ipv4(&mut self, id: NodeId, enabled: bool) -> bool {
        let previous = self.topology.clone();
        if self.topology.set_running_dhcp_client(id, enabled).is_err() {
            return false;
        }
        self.record_if_changed(previous);
        true
    }

    pub(crate) fn acquire_ipv4(&mut self, id: NodeId) -> Result<DhcpReport, DhcpProblem> {
        self.request_ipv4(id, false)
    }

    pub(crate) fn renew_ipv4(&mut self, id: NodeId) -> Result<DhcpReport, DhcpProblem> {
        self.request_ipv4(id, true)
    }

    pub(crate) fn release_ipv4(&mut self, id: NodeId) -> Result<bool, DhcpProblem> {
        if self.dhcp_address(id).is_none() {
            return Err(DhcpProblem::NoLease);
        }
        let (_, runtime) = self.dhcp.as_mut().ok_or(DhcpProblem::NoLease)?;
        self.transaction = self.transaction.wrapping_add(1);
        runtime
            .release(Endpoint { node: id, port: 0 }, self.transaction)
            .map(|report| report.released)
            .map_err(|_| DhcpProblem::InvalidService)
    }

    fn request_ipv4(&mut self, id: NodeId, renew: bool) -> Result<DhcpReport, DhcpProblem> {
        if self.topology.nodes().count() > MAX_INTERACTIVE_NODES {
            return Err(DhcpProblem::TooLarge);
        }
        if self
            .dhcp
            .as_ref()
            .is_none_or(|(revision, _)| *revision != self.revision)
        {
            let mut candidates = self
                .topology
                .nodes()
                .flat_map(|(node, device)| {
                    (0..device.profile.ports().len()).map(move |port| Endpoint {
                        node,
                        port: port as u16,
                    })
                })
                .filter(|&end| self.topology.effective_dhcp_pool(end, false).is_some());
            let end = candidates.next().ok_or(DhcpProblem::NoService)?;
            if candidates.next().is_some() {
                return Err(DhcpProblem::ManyServices);
            }
            let runtime = DhcpSession::configured_snapshot(self.topology.clone(), end)
                .map_err(|_| DhcpProblem::InvalidService)?;
            self.dhcp = Some((self.revision, runtime));
        }
        let (_, runtime) = self.dhcp.as_mut().ok_or(DhcpProblem::InvalidService)?;
        self.transaction = self.transaction.wrapping_add(1);
        let client = Endpoint { node: id, port: 0 };
        let report = runtime
            .request_with_retry(client, self.transaction, renew)
            .map_err(|_| DhcpProblem::InvalidService)?;
        if report.address.is_none() {
            let cause = report
                .trace
                .iter()
                .rev()
                .find_map(|entry| match entry.action {
                    Action::Dropped { reason, .. } if reason != Drop::NoDhcpDelivery => {
                        Some(reason)
                    }
                    _ => None,
                })
                .unwrap_or(Drop::NoDhcpDelivery);
            return Err(DhcpProblem::NotDelivered(cause));
        }
        Ok(report)
    }
}

#[derive(Default, Eq, PartialEq)]
enum ServerTab {
    #[default]
    Dhcp,
    Dns,
    Http,
}

#[derive(Default)]
pub(crate) struct ServerDesktop {
    ipv4: ConfigDraft,
    gateway: ConfigDraft,
    source: Option<DhcpPool>,
    start: String,
    prefix: String,
    slots: String,
    router: String,
    dns: String,
    exclusions: String,
    invalid: bool,
    tab: ServerTab,
    site: crate::web::SiteEditor,
    dns_name: String,
    dns_address: String,
    dns_ttl: String,
    dns_error: bool,
}

impl ServerDesktop {
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) -> bool {
        let tr = |en, ru| label(locale, en, ru);
        debug_assert!(
            workspace
                .topology
                .node(id)
                .is_some_and(|node| node.profile == Profile::Server)
        );
        let end = Endpoint { node: id, port: 0 };
        ui.horizontal(|ui| {
            ui.label(tr("Server IPv4", "IPv4 сервера"));
        });
        crate::pc::show_ip_config(ui, workspace, id, &mut self.ipv4, &mut self.gateway, locale);
        ui.separator();
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, ServerTab::Dhcp, "DHCP");
            ui.selectable_value(&mut self.tab, ServerTab::Dns, "DNS");
            ui.selectable_value(&mut self.tab, ServerTab::Http, "HTTP");
            close = ui.button(locale.get(Text::Close)).clicked();
        });
        if self.tab == ServerTab::Http {
            self.site.show(ui, workspace, id, locale);
            return close;
        }
        if self.tab == ServerTab::Dns {
            self.show_dns(ui, workspace, id, locale);
            return close;
        }
        let current = workspace.topology.dhcp_pool(end, false);
        if self.source.as_ref() != current {
            self.load(current.cloned());
        }
        ui.heading(tr("DHCP service", "Служба DHCP"));
        ui.label(if current.is_some() {
            tr("Service configured", "Служба настроена")
        } else {
            tr("Service disabled", "Служба выключена")
        });
        egui::Grid::new(("dhcp-settings", id.get(), matches!(locale, Locale::Ru)))
            .num_columns(2)
            .min_col_width(168.0)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                for (name, value, limit) in [
                    (tr("Start address", "Начальный адрес"), &mut self.start, 15),
                    (
                        tr("Subnet prefix (e.g. 24)", "Префикс подсети (например, 24)"),
                        &mut self.prefix,
                        2,
                    ),
                    (tr("Maximum users", "Максимум клиентов"), &mut self.slots, 4),
                    (
                        tr("Router (optional)", "Шлюз (необязательно)"),
                        &mut self.router,
                        15,
                    ),
                    (
                        tr("DNS (optional)", "DNS (необязательно)"),
                        &mut self.dns,
                        15,
                    ),
                    (
                        tr("Excluded ranges (optional)", "Исключённые диапазоны"),
                        &mut self.exclusions,
                        1024,
                    ),
                ] {
                    ui.label(name);
                    if ui
                        .add(
                            egui::TextEdit::singleline(value)
                                .desired_width(196.0)
                                .char_limit(limit),
                        )
                        .changed()
                    {
                        self.invalid = false;
                    }
                    ui.end_row();
                }
            });
        ui.weak(tr(
            "Separate excluded addresses or IP-IP ranges with commas.",
            "Исключения: отдельные адреса или диапазоны IP-IP через запятую.",
        ));
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr("Enable / apply pool", "Включить / применить пул"))
                .clicked()
            {
                let previous = workspace.topology.clone();
                let result = self.parse().and_then(|pool| {
                    let server = workspace.topology.host_ipv4(id, false).ok_or(())?;
                    if !pool.matches_interface(server.address(), server.prefix()) {
                        return Err(());
                    }
                    workspace
                        .topology
                        .set_running_dhcp_pool(end, Some(pool))
                        .map_err(|_| ())
                });
                self.invalid = result.is_err();
                if !self.invalid {
                    workspace.record_if_changed(previous);
                }
            }
            if ui
                .add_enabled(
                    self.source.is_some(),
                    egui::Button::new(tr("Disable DHCP", "Выключить DHCP")),
                )
                .clicked()
            {
                let previous = workspace.topology.clone();
                if workspace.topology.set_running_dhcp_pool(end, None).is_ok() {
                    workspace.record_if_changed(previous);
                }
            }
        });
        if self.invalid {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "Invalid pool. Configure the server IPv4 and use a range inside that subnet.",
                    "Пул не принят. Настройте IPv4 сервера и укажите диапазон в той же подсети.",
                ),
            );
        }
        close
    }

    fn show_dns(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .unwrap_or_default();
        let server_configured = workspace.topology.host_ipv4(id, false).is_some();
        let mut enabled = config.enabled;
        if ui
            .add_enabled(
                server_configured || enabled,
                egui::Checkbox::new(&mut enabled, tr("Enable DNS", "Включить DNS")),
            )
            .changed()
        {
            config.enabled = enabled;
            self.dns_error = !workspace.set_dns(id, config.clone());
        }
        if !server_configured {
            ui.weak(tr(
                "Set the server IPv4 before enabling DNS.",
                "Настройте IPv4 сервера перед включением DNS.",
            ));
        }
        ui.heading(tr("A records", "Записи A"));
        ui.weak(tr(
            "These names are available only in the virtual network.",
            "Эти имена доступны только в виртуальной сети.",
        ));
        egui::Grid::new(("dns-fields", id.get()))
            .num_columns(2)
            .min_col_width(164.0)
            .show(ui, |ui| {
                for (name, value, limit) in [
                    (tr("Hostname", "Имя узла"), &mut self.dns_name, 254),
                    ("IPv4", &mut self.dns_address, 15),
                    (
                        tr(
                            "TTL in seconds (default: 60)",
                            "TTL в секундах (по умолчанию: 60)",
                        ),
                        &mut self.dns_ttl,
                        10,
                    ),
                ] {
                    ui.label(name);
                    if ui
                        .add(
                            egui::TextEdit::singleline(value)
                                .desired_width(190.0)
                                .char_limit(limit),
                        )
                        .changed()
                    {
                        self.dns_error = false;
                    }
                    ui.end_row();
                }
            });
        if ui
            .button(tr("Save A record", "Сохранить запись A"))
            .clicked()
        {
            self.dns_error = !self.dns_input().is_some_and(|(name, record)| {
                config.zone.put(name, record) && workspace.set_dns(id, config.clone())
            });
        }
        if self.dns_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "Record not saved. Check the hostname, IPv4, TTL and 256-record limit.",
                    "Запись не сохранена. Проверьте имя, IPv4, TTL и предел в 256 записей.",
                ),
            );
        }
        if config.zone.iter().next().is_none() {
            ui.weak(tr("No records yet.", "Записей пока нет."));
        }
        let mut remove = None;
        for (name, record) in config.zone.iter() {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "{} · A · {} · TTL {}",
                    name.as_str(),
                    record.address,
                    record.ttl
                ));
                if ui.small_button(tr("Edit", "Изменить")).clicked() {
                    self.dns_name = name.as_str().into();
                    self.dns_address = record.address.to_string();
                    self.dns_ttl = record.ttl.to_string();
                    self.dns_error = false;
                }
                if ui.small_button(tr("Remove", "Удалить")).clicked() {
                    remove = Some(name.clone());
                }
            });
        }
        if let Some(name) = remove {
            config.zone.remove(&name);
            self.dns_error = !workspace.set_dns(id, config);
        }
    }

    fn dns_input(&self) -> Option<(DnsName, DnsRecord)> {
        let name = DnsName::parse(self.dns_name.trim())?;
        let address = self.dns_address.trim().parse().ok()?;
        let ttl = if self.dns_ttl.trim().is_empty() {
            60
        } else {
            self.dns_ttl.trim().parse().ok()?
        };
        Some((name, DnsRecord { address, ttl }))
    }

    fn load(&mut self, pool: Option<DhcpPool>) {
        if let Some(pool) = &pool {
            self.start = pool.start().to_string();
            self.prefix = pool.prefix().to_string();
            self.slots = pool.slots().to_string();
            self.router = pool.gateway().map_or_else(String::new, |ip| ip.to_string());
            self.dns = pool.dns().map_or_else(String::new, |ip| ip.to_string());
            self.exclusions = pool
                .exclusions()
                .map(|range| {
                    if range.start() == range.end() {
                        range.start().to_string()
                    } else {
                        format!("{}-{}", range.start(), range.end())
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
        }
        self.source = pool;
        self.invalid = false;
    }

    fn parse(&self) -> Result<DhcpPool, ()> {
        fn ip(text: &str) -> Result<Ipv4Addr, ()> {
            text.trim().parse().map_err(|_| ())
        }
        fn optional(text: &str) -> Result<Option<Ipv4Addr>, ()> {
            if text.trim().is_empty() {
                Ok(None)
            } else {
                ip(text).map(Some)
            }
        }
        let mut exclusions = Vec::new();
        if !self.exclusions.trim().is_empty() {
            for entry in self.exclusions.split(',') {
                let (a, b) = entry.split_once('-').unwrap_or((entry, entry));
                exclusions.push(ip(a)?..=ip(b)?);
            }
        }
        DhcpPool::new(
            ip(&self.start)?,
            self.prefix.trim().parse().map_err(|_| ())?,
            self.slots.trim().parse().map_err(|_| ())?,
            optional(&self.router)?,
            optional(&self.dns)?,
            &exclusions,
        )
        .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Kind};
    use netlab_topology::{HostIpv4, Medium};

    #[test]
    fn window_input_preflight_accepts_ranges_and_rejects_bad_tokens() {
        let mut window = ServerDesktop {
            start: "192.168.10.10".into(),
            prefix: "24".into(),
            slots: "5".into(),
            exclusions: "192.168.10.11-192.168.10.12,192.168.10.14".into(),
            ..Default::default()
        };
        let pool = window.parse().unwrap();
        assert_eq!(pool.offers().count(), 2);
        window.exclusions.push_str(",oops");
        assert!(window.parse().is_err());
    }

    #[test]
    fn window_runtime_shares_leases_but_discards_them_after_workspace_change() {
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let server = add(Kind::Server);
        let switch = add(Kind::Switch);
        let a = add(Kind::Pc);
        let b = add(Kind::Pc);
        let end = |node| Endpoint { node, port: 0 };
        for (port, id) in [server, a, b].into_iter().enumerate() {
            assert!(ws.change(Change::Connect {
                a: end(id),
                b: Endpoint {
                    node: switch,
                    port: port as u16
                },
                cable: Some(Medium::Copper),
            }));
        }
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        assert!(ws.auto_ipv4(a, true));
        assert!(ws.auto_ipv4(b, true));
        assert_eq!(ws.acquire_ipv4(a), Err(DhcpProblem::NoService));
        let before = ws.topology.clone();
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new(ip(10), 24, 2, None, None, &[]).unwrap()),
            )
            .unwrap();
        ws.record_if_changed(before);
        let revision = ws.revision;
        ws.acquire_ipv4(a).unwrap();
        ws.acquire_ipv4(b).unwrap();
        assert_eq!(ws.revision, revision);
        assert_eq!(ws.dhcp_address(a).unwrap().lease.address, ip(10));
        assert_eq!(ws.dhcp_address(b).unwrap().lease.address, ip(11));
        assert_eq!(ws.topology.host_ipv4(a, false), None);
        let before = ws.topology.clone();
        ws.topology.set_power(server, false).unwrap();
        ws.record_if_changed(before);
        assert_eq!(ws.dhcp_address(a), None);
        assert_eq!(
            ws.acquire_ipv4(a),
            Err(DhcpProblem::NotDelivered(Drop::DeviceUnpowered))
        );
    }
}

#[cfg(test)]
mod router_binding_tests {
    use super::*;
    use crate::{Change, DeviceTerminal, Kind};
    use netlab_simulation_core::Tick;

    #[test]
    fn router_console_shows_only_its_active_runtime_bindings() {
        let mut ws = Workspace::new();
        ws.add(Kind::Router);
        let id = ws.selected.unwrap();
        ws.add(Kind::Router);
        let unrelated = ws.selected.unwrap();
        ws.add(Kind::Pc);
        let client = ws.selected.unwrap();
        let endpoints = |node| Endpoint { node, port: 0 };
        assert!(ws.change(Change::Connect {
            a: endpoints(id),
            b: endpoints(client),
            cable: None
        }));
        assert!(ws.auto_ipv4(client, true));
        let mut term = DeviceTerminal::default();
        for line in [
            "enable",
            "configure terminal",
            "interface g0/0",
            "ip address 10.10.0.1 255.255.255.0",
            "exit",
            "ip dhcp excluded-address 10.10.0.1 10.10.0.9",
            "ip dhcp pool student",
            "network 10.10.0.0 255.255.255.0",
            "default-router 10.10.0.1",
            "end",
        ] {
            term.input = line.into();
            term.execute(&mut ws, id, Locale::En);
        }

        let report = ws.acquire_ipv4(client).unwrap();
        let address = report.address.unwrap().lease;
        assert_eq!(address.address, Ipv4Addr::new(10, 10, 0, 10));
        let before = ws.revision;
        let mut show = |ws: &mut Workspace, node| {
            term.input = "show ip dhcp binding".into();
            let start = term.transcript.len();
            term.execute(ws, node, Locale::En);
            term.transcript
                .iter()
                .skip(start)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let output = show(&mut ws, id);
        assert!(output.contains("10.10.0.10"));
        assert!(output.contains(&address.expires.0.to_string()));
        assert!(!show(&mut ws, unrelated).contains("10.10.0.10"));
        ws.dhcp
            .as_mut()
            .unwrap()
            .1
            .advance(Tick(address.expires.0))
            .unwrap();
        assert!(!show(&mut ws, id).contains("10.10.0.10"));
        assert_eq!(ws.revision, before);
    }
}
