use crate::{ConfigDraft, Endpoint, Locale, NodeId, Profile, Text, Workspace, egui};
use netlab_packet_core::{Action, DhcpAddress, DhcpReport, DhcpSession, Drop};
use netlab_topology::DhcpPool;
use std::net::Ipv4Addr;

const MAX_INTERACTIVE_NODES: usize = 64;

pub(crate) fn label(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if matches!(locale, Locale::Ru) { ru } else { en }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DhcpProblem {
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

    pub(crate) fn auto_ipv4(&mut self, id: NodeId, enabled: bool) -> bool {
        let previous = self.topology.clone();
        if self.topology.set_running_dhcp_client(id, enabled).is_err() {
            return false;
        }
        self.record_if_changed(previous);
        true
    }

    pub(crate) fn acquire_ipv4(&mut self, id: NodeId) -> Result<DhcpReport, DhcpProblem> {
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
                .filter(|&end| self.topology.dhcp_pool(end, false).is_some());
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
        let report = runtime
            .acquire(Endpoint { node: id, port: 0 }, self.transaction)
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

#[derive(Default)]
pub(crate) struct ServerDesktop {
    ipv4: ConfigDraft,
    source: Option<DhcpPool>,
    start: String,
    prefix: String,
    slots: String,
    router: String,
    dns: String,
    exclusions: String,
    invalid: bool,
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
        crate::pc::show_ip_config(ui, workspace, id, &mut self.ipv4, locale);
        ui.separator();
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
        let mut close = false;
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
            close = ui.button(locale.get(Text::Close)).clicked();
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
