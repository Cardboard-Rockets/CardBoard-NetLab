//! Read-only snapshot of the paused or running virtual packet probe.
use crate::{Locale, NodeId, egui};
use netlab_packet_core::{
    EchoSession,
    observations::{TcpPhase, ZoneSession, ZoneSessionKind},
};
use netlab_topology::Project;

fn tr(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if locale == Locale::Ru { ru } else { en }
}

fn flow(locale: Locale, row: ZoneSession) -> (String, String) {
    match row.kind {
        ZoneSessionKind::Echo {
            identifier,
            sequence,
        } => (
            format!("ICMP Echo · {identifier}/{sequence}"),
            format!("{} → {}", row.source, row.destination),
        ),
        ZoneSessionKind::Udp {
            source_port,
            destination_port,
        } => (
            "UDP".into(),
            format!(
                "{}:{source_port} → {}:{destination_port}",
                row.source, row.destination
            ),
        ),
        ZoneSessionKind::Tcp {
            source_port,
            destination_port,
            phase,
        } => {
            let phase = match phase {
                TcpPhase::Opening => tr(locale, "Opening", "Установка"),
                TcpPhase::Established => tr(locale, "Established", "Установлено"),
                TcpPhase::Closing => tr(locale, "Closing", "Завершение"),
            };
            (
                format!("TCP · {phase}"),
                format!(
                    "{}:{source_port} → {}:{destination_port}",
                    row.source, row.destination
                ),
            )
        }
    }
}

pub(super) fn show(
    ui: &mut egui::Ui,
    project: &Project,
    router: NodeId,
    locale: Locale,
    probe: Option<&EchoSession>,
) {
    if project.firewall(router, false).is_none() {
        return;
    }
    let t = |en, ru| tr(locale, en, ru);
    ui.push_id(("zone-inspection-live", router.get()), |ui| {
        ui.collapsing(t("Zone firewall: active exchanges", "Зональный экран: активные обмены"), |ui| {
            ui.weak(t(
                "Only the current simulation is shown. To inspect an exchange, pause and step through a packet.",
                "Показана только текущая симуляция. Чтобы увидеть обмен, поставьте её на паузу и пошагово проведите пакет.",
            ));
            let Some(probe) = probe.filter(|p| p.matches_project(project) && !p.is_complete()) else {
                ui.label(t("No running simulation", "Нет активной симуляции"));
                return;
            };
            let rows = || probe.zone_sessions().filter(|row| row.ingress.node == router);
            let count = rows().count();
            if count == 0 {
                ui.label(t("No active exchanges for this router", "У маршрутизатора нет активных обменов"));
                return;
            }
            ui.label(format!("{}: {count}", t("Active", "Активно")));
            egui::ScrollArea::vertical().id_salt("rows").max_height(160.0).show(ui, |ui| {
                for row in rows() {
                    let (label, addresses) = flow(locale, row);
                    ui.separator();
                    ui.strong(label);
                    ui.add(egui::Label::new(addresses).wrap());
                    let name = |port: netlab_topology::Endpoint| project.node(router).and_then(|node| node.port(port.port)).map(|p| p.name).unwrap_or("—");
                    let remaining = row.expires_at.0.saturating_sub(probe.now().0) as f64
                        * netlab_simulation_core::MICROS_PER_TICK as f64 / 1_000_000.0;
                    ui.weak(format!(
                        "{} → {} · {} {remaining:.1} {}",
                        name(row.ingress), name(row.egress), t("expires in", "истекает через"), t("s", "с"),
                    ));
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Endpoint, Position, Profile};

    #[test]
    fn renders_protocol_without_hiding_endpoints_or_tcp_phase() {
        let Applied::NodeAdded(node) = Project::default()
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router")
        };
        let mut row = ZoneSession {
            ingress: Endpoint { node, port: 0 },
            egress: Endpoint { node, port: 1 },
            source: "192.0.2.7".parse().unwrap(),
            destination: "203.0.113.8".parse().unwrap(),
            kind: ZoneSessionKind::Echo {
                identifier: 4,
                sequence: 9,
            },
            expires_at: netlab_simulation_core::Tick(12),
        };
        for locale in [Locale::En, Locale::Ru] {
            let (label, addresses) = flow(locale, row);
            assert_eq!(label, "ICMP Echo · 4/9");
            assert_eq!(addresses, "192.0.2.7 → 203.0.113.8");
        }
        let source_port = 53000.try_into().unwrap();
        let destination_port = 53.try_into().unwrap();
        row.kind = ZoneSessionKind::Udp {
            source_port,
            destination_port,
        };
        assert_eq!(
            flow(Locale::En, row),
            ("UDP".into(), "192.0.2.7:53000 → 203.0.113.8:53".into())
        );
        row.kind = ZoneSessionKind::Tcp {
            source_port,
            destination_port,
            phase: TcpPhase::Established,
        };
        assert_eq!(flow(Locale::En, row).0, "TCP · Established");
        assert_eq!(flow(Locale::Ru, row).0, "TCP · Установлено");
    }
}
