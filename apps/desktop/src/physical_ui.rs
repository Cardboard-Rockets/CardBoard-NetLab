//! Original, schematic hardware panels. Every light and connector reflects the
//! actual simulated equipment model; no read or write to host networking.
use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_topology::{Endpoint, EquipmentModel, LinkState, Medium, NimModule, NimSlot, Profile};

const CASE: egui::Color32 = egui::Color32::from_rgb(40, 52, 63);
const EDGE: egui::Color32 = egui::Color32::from_rgb(107, 127, 142);
const FACE: egui::Color32 = egui::Color32::from_rgb(27, 37, 45);
const INK: egui::Color32 = egui::Color32::from_rgb(222, 233, 240);
const GREEN: egui::Color32 = egui::Color32::from_rgb(67, 221, 146);
const AMBER: egui::Color32 = egui::Color32::from_rgb(234, 174, 86);

pub(crate) fn show(ui: &mut egui::Ui, ws: &mut Workspace, id: NodeId, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    let Some(node) = ws.topology.node(id).cloned() else {
        return;
    };
    let power = ws.topology.powered(id) == Some(true);
    ui.horizontal_wrapped(|ui| {
        ui.heading(tr("Physical", "Оборудование"));
        if ui
            .add(egui::Button::new(if power {
                tr("Switch off", "Выключить")
            } else {
                tr("Switch on", "Включить")
            }))
            .clicked()
        {
            let before = ws.topology.clone();
            if ws.topology.set_power(id, !power).is_ok() {
                ws.record_if_changed(before);
            }
        }
        ui.colored_label(
            if power { GREEN } else { AMBER },
            if power {
                tr("Powered", "Питание включено")
            } else {
                tr("Off", "Выключено")
            },
        );
    });
    egui::ScrollArea::vertical()
        .id_salt(("physical", id.get()))
        .show(ui, |ui| {
            if node.model.is_some_and(EquipmentModel::is_mobile_client) {
                ui.label(if node.model == Some(EquipmentModel::Smartphone) {
                    tr(
                        "Smartphone • built-in Wi-Fi • no Ethernet socket",
                        "Смартфон • встроенный Wi-Fi • без Ethernet",
                    )
                } else {
                    tr(
                        "Laptop • built-in Wi-Fi • GigabitEthernet • RS232",
                        "Ноутбук • встроенный Wi-Fi • GigabitEthernet • RS232",
                    )
                });
                let (response, painter) =
                    ui.allocate_painter(egui::vec2(220.0, 140.0), egui::Sense::hover());
                crate::canvas_ui::device_glyph(
                    &painter,
                    response.rect,
                    crate::Kind::Pc,
                    node.model,
                    if power { GREEN } else { AMBER },
                    ui.visuals().dark_mode,
                );
                ui.label(if ws.wireless.access_point(&ws.topology, id).is_some() {
                    tr("Wi-Fi associated", "Wi-Fi подключён")
                } else {
                    tr("Wi-Fi not associated", "Wi-Fi не подключён")
                });
            } else if node.model == Some(EquipmentModel::WirelessAccessPoint) {
                ui.label(tr(
                    "Layer 2 wireless access point • Ethernet uplink",
                    "Точка доступа Wi-Fi уровня L2 • порт Ethernet",
                ));
                let (response, painter) =
                    ui.allocate_painter(egui::vec2(180.0, 95.0), egui::Sense::hover());
                crate::canvas_ui::device_glyph(
                    &painter,
                    response.rect,
                    crate::Kind::Bridge,
                    node.model,
                    GREEN,
                    ui.visuals().dark_mode,
                );
            } else if node.model == Some(EquipmentModel::InternetCloud) {
                ui.label(tr(
                    "Virtual WAN boundary · no host connection until explicitly enabled",
                    "Виртуальная граница WAN · выход наружу только после явного включения",
                ));
                let (response, painter) =
                    ui.allocate_painter(egui::vec2(160.0, 95.0), egui::Sense::hover());
                crate::canvas_ui::device_glyph(
                    &painter,
                    response.rect,
                    crate::Kind::Server,
                    node.model,
                    GREEN,
                    ui.visuals().dark_mode,
                );
            } else if matches!(node.profile, Profile::Computer | Profile::Server) {
                host_front(ui, node.profile, power);
                ui.label(tr("Rear connectors", "Задняя панель"));
            }
            egui::Frame::new()
                .fill(CASE)
                .stroke(egui::Stroke::new(2.0_f32, EDGE))
                .corner_radius(8)
                .inner_margin(8)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("NETLAB").strong().color(INK));
                        ui.label(egui::RichText::new(format!("  {}", node.name)).color(INK));
                    });
                    let per_row = ((ui.available_width() / 61.0).floor() as usize).clamp(1, 10);
                    let ports: Vec<_> = node.ports().iter().collect();
                    for row in ports.chunks(per_row) {
                        ui.horizontal(|ui| {
                            for &(port, descriptor) in row {
                                let endpoint = Endpoint { node: id, port };
                                let state = ws.topology.link_state(endpoint);
                                // Physical presence and operational state are
                                // different: an empty powered-off port is still empty.
                                let cable = ws.topology.link_at(endpoint);
                                let tooltip = cable
                                    .and_then(|(_, link)| {
                                        let peer = link
                                            .ends
                                            .iter()
                                            .copied()
                                            .find(|other| *other != endpoint)?;
                                        let remote = ws.topology.node(peer.node)?;
                                        Some(format!(
                                            "{} -> {} / {}\n{:?}",
                                            descriptor.name,
                                            remote.name,
                                            remote.port(peer.port)?.name,
                                            state
                                        ))
                                    })
                                    .unwrap_or_else(|| {
                                        format!(
                                            "{} · {}",
                                            descriptor.name,
                                            tr("No cable", "Без кабеля")
                                        )
                                    });
                                socket(
                                    ui,
                                    descriptor.medium,
                                    descriptor.short.unwrap_or(descriptor.name),
                                    indicator(cable.is_some(), state),
                                    &tooltip,
                                );
                            }
                        });
                    }
                    if ports.is_empty() {
                        ui.label(tr("No connectors", "Нет разъёмов"));
                    }
                });
            if node.model == Some(EquipmentModel::Router4331) {
                ui.separator();
                ui.strong(tr("Expansion bays • NIM", "Модули расширения • NIM"));
                ui.weak(tr(
                    "Switch off before inserting or removing a module.",
                    "Перед установкой или снятием модуля выключите питание.",
                ));
                for (n, slot) in [(1, NimSlot::One), (2, NimSlot::Two)] {
                    let installed = node.nim_module(slot).is_some();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("NIM {n}"));
                        ui.label(if installed {
                            "NIM-2T"
                        } else {
                            tr("Empty bay", "Пустой слот")
                        });
                        if ui
                            .add_enabled(
                                !power,
                                egui::Button::new(if installed {
                                    tr("Remove", "Снять")
                                } else {
                                    tr("Install NIM-2T", "Установить NIM-2T")
                                }),
                            )
                            .clicked()
                        {
                            let before = ws.topology.clone();
                            let result = ws.topology.set_nim_module(
                                id,
                                slot,
                                (!installed).then_some(NimModule::Serial2T),
                            );
                            if result.is_ok() {
                                ws.record_if_changed(before);
                            } else {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    tr(
                                        "Disconnect and clear module ports before removing.",
                                        "Отключите кабели и сбросьте настройки портов модуля.",
                                    ),
                                );
                            }
                        }
                    });
                }
            }
            ui.weak(tr(
                "Green = link up · Amber = connected but inactive · Dark = no link",
                "Зелёный = линк поднят · Жёлтый = подключён, но неактивен · Тёмный = нет линка",
            ));
        });
}

fn indicator(cabled: bool, state: Option<LinkState>) -> egui::Color32 {
    if !cabled {
        egui::Color32::DARK_GRAY
    } else if state == Some(LinkState::Up) {
        GREEN
    } else {
        AMBER
    }
}

fn socket(ui: &mut egui::Ui, medium: Medium, name: &str, light: egui::Color32, tooltip: &str) {
    let (response, painter) = ui.allocate_painter(egui::vec2(55.0, 55.0), egui::Sense::hover());
    let r = response.rect;
    let port = egui::Rect::from_center_size(
        r.center_top() + egui::vec2(0.0, 18.0),
        egui::vec2(42.0, 25.0),
    );
    painter.rect_filled(port, 3, FACE);
    painter.rect_stroke(
        port,
        3,
        egui::Stroke::new(1.2_f32, EDGE),
        egui::StrokeKind::Inside,
    );
    let c = port.center();
    match medium {
        Medium::Copper | Medium::Console => {
            let hole = egui::Rect::from_center_size(c, egui::vec2(28.0, 14.0));
            painter.rect_filled(hole, 1, egui::Color32::BLACK);
            painter.rect_filled(
                egui::Rect::from_center_size(c + egui::vec2(0.0, 8.0), egui::vec2(13.0, 5.0)),
                1,
                egui::Color32::BLACK,
            );
            for i in 0..8 {
                let x = hole.left() + 3.0 + i as f32 * 3.2;
                painter.line_segment(
                    [
                        egui::pos2(x, hole.top() + 1.0),
                        egui::pos2(x, hole.top() + 5.0),
                    ],
                    egui::Stroke::new(1.0_f32, AMBER),
                );
            }
        }
        Medium::Fiber => {
            for dx in [-8.0, 8.0] {
                painter.circle_stroke(
                    c + egui::vec2(dx, 0.0),
                    5.5,
                    egui::Stroke::new(2.0_f32, EDGE),
                );
            }
        }
        Medium::Serial => {
            for y in [-3.0, 3.0] {
                for x in [-10.0, -5.0, 0.0, 5.0, 10.0] {
                    painter.circle_filled(c + egui::vec2(x, y), 1.4, INK);
                }
            }
        }
    }
    painter.circle_filled(egui::pos2(port.right() - 4.0, port.top() + 4.0), 2.8, light);
    painter.text(
        r.center_bottom() - egui::vec2(0.0, 9.0),
        egui::Align2::CENTER_CENTER,
        name,
        egui::FontId::monospace(9.5),
        INK,
    );
    response.on_hover_text(tooltip);
}

fn host_front(ui: &mut egui::Ui, profile: Profile, power: bool) {
    let (response, painter) = ui.allocate_painter(
        egui::vec2(ui.available_width().max(40.0), 132.0),
        egui::Sense::hover(),
    );
    let r = response.rect;
    let chassis = egui::Rect::from_center_size(
        r.center(),
        egui::vec2(
            if profile == Profile::Computer {
                160.0_f32
            } else {
                220.0_f32
            }
            .min(r.width() - 10.0),
            116.0,
        ),
    );
    painter.rect_filled(chassis, 8, CASE);
    painter.rect_stroke(
        chassis,
        8,
        egui::Stroke::new(2.0_f32, EDGE),
        egui::StrokeKind::Inside,
    );
    if profile == Profile::Computer {
        let display = chassis.shrink2(egui::vec2(14.0, 16.0));
        painter.rect_filled(
            display,
            3,
            if power {
                egui::Color32::from_rgb(45, 74, 82)
            } else {
                FACE
            },
        );
        painter.text(
            display.center(),
            egui::Align2::CENTER_CENTER,
            "NETLAB",
            egui::FontId::proportional(16.0),
            INK,
        );
    } else {
        for row in 0..4 {
            let y = chassis.top() + 12.0 + row as f32 * 23.0;
            let bay = egui::Rect::from_min_size(
                egui::pos2(chassis.left() + 12.0, y),
                egui::vec2(chassis.width() - 24.0, 19.0),
            );
            painter.rect_filled(bay, 3, FACE);
            for col in 0..8 {
                let x = bay.left() + 8.0 + col as f32 * 7.0;
                painter.line_segment(
                    [egui::pos2(x, y + 5.0), egui::pos2(x, y + 14.0)],
                    egui::Stroke::new(2.0_f32, CASE),
                );
            }
        }
    }
    painter.circle_filled(
        chassis.right_bottom() - egui::vec2(9.0, 9.0),
        3.3,
        if power {
            GREEN
        } else {
            egui::Color32::DARK_GRAY
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Kind};

    #[test]
    fn socket_light_never_marks_empty_ports_connected() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        let plugged = Endpoint {
            node: switch,
            port: 0,
        };
        let empty = Endpoint {
            node: switch,
            port: 1,
        };
        let peer = Endpoint { node: pc, port: 0 };
        assert!(ws.change(Change::Connect {
            a: plugged,
            b: peer,
            cable: Some(Medium::Copper)
        }));
        let status = |ws: &Workspace, endpoint| {
            indicator(
                ws.topology.link_at(endpoint).is_some(),
                ws.topology.link_state(endpoint),
            )
        };
        assert_eq!(status(&ws, plugged), GREEN);
        assert_eq!(status(&ws, empty), egui::Color32::DARK_GRAY);
        ws.topology.set_running_port(empty, false).unwrap();
        assert_eq!(ws.topology.link_state(empty), Some(LinkState::AdminDown));
        assert_eq!(status(&ws, empty), egui::Color32::DARK_GRAY);
        ws.topology.set_running_port(plugged, false).unwrap();
        assert_eq!(status(&ws, plugged), AMBER);
        ws.topology.set_running_port(plugged, true).unwrap();
        ws.topology.set_power(pc, false).unwrap();
        assert_eq!(status(&ws, plugged), AMBER);
        ws.topology.set_power(pc, true).unwrap();
        ws.topology.set_power(switch, false).unwrap();
        assert_eq!(ws.topology.link_state(empty), Some(LinkState::PowerOff));
        assert_eq!(status(&ws, plugged), AMBER);
        assert_eq!(status(&ws, empty), egui::Color32::DARK_GRAY);
        ws.topology.set_power(switch, true).unwrap();
        assert_eq!(status(&ws, plugged), GREEN);
    }
}
