//! Detached read-only canvas view. Editing and simulation remain in the main window.
use crate::{Kind, Locale, canvas_ui, egui, minimap, services::label};
use egui::{Align2, FontId, Rect, Sense, Stroke, StrokeKind, Vec2, vec2};
use netlab_topology::Project;

#[derive(Default)]
pub(super) struct Presentation {
    open: bool,
    focus: bool,
    zoom: Option<f32>,
}

impl Presentation {
    pub(super) fn open(&mut self) {
        if !self.open {
            self.zoom = None;
        }
        self.open = true;
        self.focus = true;
    }

    pub(super) fn show(&mut self, ctx: &egui::Context, project: &Project, locale: Locale) {
        if !self.open {
            return;
        }
        let title = label(locale, "Topology presentation", "Показ схемы");
        let close = ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("topology-presentation"),
            egui::ViewportBuilder::default()
                .with_title(title)
                .with_inner_size([850.0, 560.0]),
            |child, class| {
                if child.input(|input| input.viewport().close_requested())
                    || child.input_mut(|input| {
                        input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
                    })
                {
                    return true;
                }
                if std::mem::take(&mut self.focus) && class != egui::ViewportClass::Embedded {
                    child.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                let mut close = false;
                if class == egui::ViewportClass::Embedded {
                    egui::Window::new(title)
                        .id(egui::Id::new("topology-presentation-embedded"))
                        .default_size(vec2(640.0, 430.0))
                        .show(child, |ui| close = self.content(ui, project, locale));
                } else {
                    egui::CentralPanel::default().show(child, |ui| {
                        close = self.content(ui, project, locale);
                    });
                }
                close
            },
        );
        if close {
            self.open = false;
        }
    }

    fn content(&mut self, ui: &mut egui::Ui, project: &Project, locale: Locale) -> bool {
        let tr = |en, ru| label(locale, en, ru);
        let empty = project.nodes().next().is_none() && project.notes().next().is_none();
        let bounds = minimap::Bounds::around(
            project
                .nodes()
                .map(|(_, node)| node.position)
                .chain(project.notes().flat_map(|(_, n)| {
                    [
                        n.position,
                        crate::Position {
                            x: n.position.x.saturating_add(220),
                            y: n.position.y.saturating_add(400),
                        },
                    ]
                }))
                .chain(project.links().filter_map(|(id, _)| project.cable_bend(id))),
        );
        let available = ui.available_size() - vec2(8.0, 38.0);
        let fit = (available.x / bounds.size.x)
            .min(available.y / bounds.size.y)
            .clamp(1.0e-8, 1.8);
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr("Close presentation", "Закрыть показ"))
                .clicked()
            {
                close = true;
            }
            ui.separator();
            if ui
                .add_enabled(!empty, egui::Button::new("−"))
                .on_hover_text(tr("Zoom out", "Уменьшить"))
                .clicked()
            {
                self.zoom = Some((self.zoom.unwrap_or(fit) / 1.25).max(1.0e-8));
            }
            if ui
                .add_enabled(
                    !empty,
                    egui::Button::new(tr("Fit", "Вписать")).selected(self.zoom.is_none()),
                )
                .clicked()
            {
                self.zoom = None;
            }
            if ui
                .add_enabled(!empty, egui::Button::new("+"))
                .on_hover_text(tr("Zoom in", "Увеличить"))
                .clicked()
            {
                self.zoom = Some((self.zoom.unwrap_or(fit) * 1.25).min(3.0));
            }
        });
        if empty {
            ui.label(tr("No devices in this topology.", "В схеме нет устройств."));
            return close;
        }
        let scale = self.zoom.unwrap_or(fit);
        ui.add_space(5.0);
        egui::ScrollArea::both()
            .id_salt("presentation-canvas")
            .show(ui, |ui| {
                let size = (bounds.size * scale).max(ui.available_size());
                let (response, painter) = ui.allocate_painter(size, Sense::hover());
                let tile = minimap::TILE * scale;
                let spare = (size - bounds.size * scale).max(Vec2::ZERO) * 0.5;
                let at = |position| response.rect.min + spare + bounds.relative(position) * scale;
                let clip = painter.clip_rect();
                let visuals = ui.visuals();
                let cable = Stroke::new(1.0_f32, visuals.widgets.noninteractive.fg_stroke.color);
                let lanes = canvas_ui::cable_lanes(project);
                for (id, link) in project.links() {
                    let [a, b] = link.ends;
                    if let (Some(a), Some(b)) = (project.node(a.node), project.node(b.node)) {
                        let ap = at(a.position) + tile * 0.5;
                        let bp = at(b.position) + tile * 0.5;
                        let path = if let Some(bend) = project.cable_bend(id) {
                            canvas_ui::CablePath::bent(ap, bp, Some(at(bend)), lanes[&id], scale)
                        } else {
                            canvas_ui::CablePath::presentation(ap, bp, lanes[&id], scale)
                        };
                        for points in path.segments() {
                            if Rect::from_two_pos(points[0], points[1])
                                .expand(1.0)
                                .intersects(clip)
                            {
                                painter.line_segment(points, cable);
                            }
                        }
                    }
                }
                for (_, device) in project.nodes() {
                    let card = Rect::from_min_size(at(device.position), tile);
                    if !card.intersects(clip) {
                        continue;
                    }
                    let color = Kind::from(device.profile).color();
                    if scale < 0.16 {
                        painter.circle_filled(card.center(), 2.0, color);
                        continue;
                    }
                    painter.rect(
                        card,
                        5,
                        visuals.panel_fill,
                        Stroke::new(1.0_f32, color),
                        StrokeKind::Inside,
                    );
                    if scale >= 0.42 {
                        painter.with_clip_rect(card.shrink(2.0)).text(
                            card.center(),
                            Align2::CENTER_CENTER,
                            &device.name,
                            FontId::proportional((11.0 * scale).max(8.0)),
                            visuals.text_color(),
                        );
                    }
                }
                for (_, note) in project.notes() {
                    let color = visuals.text_color();
                    let (card, galley) =
                        canvas_ui::note_card(&painter, at(note.position), scale, &note.text, color);
                    painter.rect(
                        card,
                        4.0,
                        visuals.panel_fill,
                        Stroke::new(1.0_f32, canvas_ui::CONNECTING_COLOR),
                        StrokeKind::Inside,
                    );
                    painter.galley(
                        card.min + Vec2::splat((9.0 * scale).max(4.0)),
                        galley,
                        color,
                    );
                }
            });
        close
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Position, Workspace};

    #[test]
    fn presentation_renders_signed_layout_in_narrow_ru_and_en_without_mutation() {
        let mut workspace = Workspace::new();
        workspace.add(Kind::Pc);
        let node = workspace.selected.unwrap();
        workspace.add(Kind::Switch);
        assert!(workspace.change(Change::Move {
            node,
            position: Position { x: -425, y: -405 }
        }));
        assert!(workspace.schedule());
        let project = workspace.topology.clone();
        let state = workspace.engine.snapshot();
        let undo = workspace.undo.len();
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let mut view = Presentation::default();
            view.open();
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(220.0, 330.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        assert!(!view.content(ui, &workspace.topology, locale));
                        assert!(ui.min_rect().right() <= 220.0);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            let exit = egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = ctx.run(
                egui::RawInput {
                    events: vec![exit],
                    ..Default::default()
                },
                |ctx| {
                    view.show(ctx, &workspace.topology, locale);
                },
            );
            assert!(!view.open);
        }
        assert_eq!(workspace.topology, project);
        assert_eq!(workspace.engine.snapshot(), state);
        assert_eq!(workspace.undo.len(), undo);
    }
}
