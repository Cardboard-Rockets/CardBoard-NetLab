//! Read-only overview of the virtual workspace. Coordinates never edit the project.
use crate::{Kind, Locale, NodeId, Position, egui, services::label};
use egui::{Pos2, Rect, Sense, Stroke, StrokeKind, Vec2, pos2, vec2};
use netlab_topology::Project;

pub(super) const TILE: Vec2 = vec2(122.0, 54.0);
const PADDING: Vec2 = vec2(32.0, 22.0);

#[derive(Clone, Copy)]
pub(super) struct Bounds {
    origin: Pos2,
    pub(super) size: Vec2,
}

impl Bounds {
    pub(super) fn around(positions: impl Iterator<Item = Position>) -> Self {
        let (min_x, min_y, max_x, max_y) =
            positions.fold((0, 0, 0, 0), |(min_x, min_y, max_x, max_y), point| {
                (
                    min_x.min(point.x),
                    min_y.min(point.y),
                    max_x.max(point.x),
                    max_y.max(point.y),
                )
            });
        Self {
            origin: pos2(min_x as f32, min_y as f32),
            size: vec2(
                (i64::from(max_x) - i64::from(min_x)) as f32,
                (i64::from(max_y) - i64::from(min_y)) as f32,
            ) + TILE
                + PADDING,
        }
    }

    pub(super) fn relative(self, p: Position) -> Vec2 {
        pos2(p.x as f32, p.y as f32) - self.origin
    }

    pub(super) fn world(self, relative: Vec2) -> Vec2 {
        self.origin.to_vec2() + relative
    }

    pub(super) fn world_rect(self) -> Rect {
        Rect::from_min_size(self.origin, self.size)
    }

    pub(super) fn relative_view(self, world: Rect) -> Rect {
        world.translate(-self.origin.to_vec2())
    }

    fn fit(self, panel: Rect) -> Plot {
        let scale = (panel.width() / self.size.x).min(panel.height() / self.size.y);
        Plot {
            frame: Rect::from_center_size(panel.center(), self.size * scale),
            scale,
        }
    }
}

struct Plot {
    frame: Rect,
    scale: f32,
}

impl Plot {
    fn place(&self, point: Vec2) -> Pos2 {
        self.frame.min + point * self.scale
    }

    fn world_at(&self, point: Pos2, bounds: Bounds) -> Vec2 {
        ((point - self.frame.min) / self.scale).clamp(Vec2::ZERO, bounds.size)
    }

    fn viewport(&self, visible: Rect) -> Rect {
        Rect::from_min_max(
            self.place(visible.min.to_vec2()),
            self.place(visible.max.to_vec2()),
        )
        .intersect(self.frame)
    }
}

pub(super) struct Controls {
    // Overview is optional so it does not reduce the main canvas height.
    pub(super) hidden: bool,
    pub(super) visible: Option<Rect>,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            hidden: true,
            visible: None,
        }
    }
}

impl Controls {
    pub(super) fn show(
        &self,
        ui: &mut egui::Ui,
        project: &Project,
        bounds: Bounds,
        selected: Option<NodeId>,
        locale: Locale,
        navigation: bool,
    ) -> Option<Vec2> {
        if self.hidden || project.nodes().next().is_none() {
            return None;
        }
        let (response, painter) = ui.allocate_painter(
            vec2(ui.available_width().clamp(12.0, 226.0), 64.0),
            if navigation {
                Sense::click()
            } else {
                Sense::hover()
            },
        );
        let panel = response.rect;
        let plot = bounds.fit(panel.shrink(5.0));
        let style = ui.visuals();
        painter.rect_filled(panel, 5, style.extreme_bg_color);
        let edge = Stroke::new(0.65_f32, style.widgets.noninteractive.bg_stroke.color);
        painter.rect_stroke(plot.frame, 0, edge, StrokeKind::Inside);
        let graph = painter.with_clip_rect(plot.frame);
        let center = |p| plot.place(bounds.relative(p) + TILE * 0.5);
        for (_, link) in project.links() {
            let [a, b] = link.ends;
            if let (Some(a), Some(b)) = (project.node(a.node), project.node(b.node)) {
                graph.line_segment([center(a.position), center(b.position)], edge);
            }
        }
        for (id, device) in project.nodes() {
            graph.circle_filled(
                center(device.position),
                if selected == Some(id) { 2.8 } else { 1.6 },
                Kind::from(device.profile).color(),
            );
        }
        if let Some(visible) = self.visible {
            let footprint = plot.viewport(visible);
            if footprint.is_positive() {
                graph.rect_stroke(footprint, 0, style.selection.stroke, StrokeKind::Inside);
            }
        }
        let response = response.on_hover_text(label(
            locale,
            "Overview · Click to center the canvas",
            "Обзор · Нажмите, чтобы переместить вид",
        ));
        if response.clicked() {
            response
                .interact_pointer_pos()
                .map(|pos| plot.world_at(pos, bounds))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_signed_extents_and_round_trips_canvas_coordinates() {
        let left = Position { x: -500, y: -25 };
        let right = Position { x: 100, y: 825 };
        let bounds = Bounds::around([left, right].into_iter());
        let panel = Rect::from_min_size(pos2(2.0, 4.0), vec2(130.0, 50.0));
        let plot = bounds.fit(panel);
        assert!(panel.contains_rect(plot.frame));
        assert_eq!(bounds.relative(left), Vec2::ZERO);
        assert!(
            plot.frame
                .contains(plot.place(bounds.relative(right) + TILE))
        );
        let requested = bounds.relative(right);
        assert!((plot.world_at(plot.place(requested), bounds) - requested).length() < 0.01);
        let far = plot.frame.max + vec2(100.0, 100.0);
        assert_eq!(plot.world_at(far, bounds), bounds.size);
        let visible = Rect::from_min_size(pos2(50.0, 200.0), vec2(75.0, 180.0));
        assert!(plot.frame.contains_rect(plot.viewport(visible)));
        assert!((plot.viewport(visible).width() - 75.0 * plot.scale).abs() < 0.01);
    }

    #[test]
    fn overview_click_returns_navigation_without_editing_project() {
        let mut ws = crate::Workspace::new();
        ws.add(Kind::Pc);
        ws.add(Kind::Switch);
        let before = ws.topology.clone();
        let bounds = Bounds::around(before.nodes().map(|(_, node)| node.position));
        assert!(Controls::default().hidden);
        let controls = Controls {
            hidden: false,
            ..Default::default()
        };
        for locale in [Locale::Ru, Locale::En] {
            let context = egui::Context::default();
            let point = pos2(35.0, 30.0);
            let frames = [
                vec![],
                vec![
                    egui::Event::PointerMoved(point),
                    egui::Event::PointerButton {
                        pos: point,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                vec![egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            ];
            let mut selected = None;
            for events in frames {
                let _ = context.run(
                    egui::RawInput {
                        events,
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(150.0, 240.0))),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            selected =
                                controls.show(ui, &ws.topology, bounds, ws.selected, locale, true);
                            assert!(ui.min_rect().right() <= 150.0);
                        });
                    },
                );
            }
            let target = selected.expect("click navigates");
            assert!(target.x >= 0.0 && target.x <= bounds.size.x);
            assert!(target.y >= 0.0 && target.y <= bounds.size.y);
        }
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn empty_and_extreme_coordinate_bounds_remain_finite() {
        let panel = Rect::from_min_size(Pos2::ZERO, vec2(50.0, 50.0));
        for bounds in [
            Bounds::around(std::iter::empty()),
            Bounds::around(
                [
                    Position {
                        x: i32::MIN,
                        y: i32::MAX,
                    },
                    Position {
                        x: i32::MAX,
                        y: i32::MIN,
                    },
                ]
                .into_iter(),
            ),
        ] {
            let plot = bounds.fit(panel);
            assert!(plot.frame.is_positive());
            assert!(plot.scale.is_normal());
            assert!(panel.contains_rect(plot.frame.expand(-0.001)));
        }
    }
}
