//! Original, resolution-independent desktop application icons.
use crate::egui::{self, Color32, Pos2, Rect, Stroke, StrokeKind, vec2};

#[derive(Clone, Copy)]
pub(super) enum Icon {
    Network,
    Prompt,
    Console,
    Browser,
    Transfer,
    Clock,
    Log,
    Mail,
    Monitor,
    Lock,
    Files,
    Phone,
    Wireless,
}

pub(super) fn tile(ui: &mut egui::Ui, caption: &str, icon: Icon, width: f32) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(width, 90.0), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, caption));
    let visuals = ui.style().interact(&response);
    ui.painter().rect(
        rect,
        7,
        if response.hovered() || response.has_focus() {
            visuals.bg_fill
        } else {
            ui.visuals().widgets.inactive.weak_bg_fill
        },
        visuals.bg_stroke,
        StrokeKind::Inside,
    );
    let center = Pos2::new(rect.center().x, rect.top() + 27.0);
    paint(ui.painter(), center, icon);
    let galley = ui.painter().layout(
        caption.into(),
        egui::FontId::proportional(12.0),
        ui.visuals().strong_text_color(),
        (width - 12.0).max(15.0),
    );
    ui.painter().galley(
        Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.top() + 55.0 + (28.0 - galley.size().y).max(0.0) * 0.5,
        ),
        galley,
        ui.visuals().strong_text_color(),
    );
    response.clicked()
}

fn paint(p: &egui::Painter, center: Pos2, icon: Icon) {
    let (bg, fg) = match icon {
        Icon::Network | Icon::Wireless | Icon::Phone => (
            Color32::from_rgb(35, 89, 83),
            Color32::from_rgb(183, 244, 218),
        ),
        Icon::Prompt | Icon::Console => (
            Color32::from_rgb(26, 44, 58),
            Color32::from_rgb(165, 218, 241),
        ),
        Icon::Browser | Icon::Monitor => (
            Color32::from_rgb(49, 83, 125),
            Color32::from_rgb(204, 228, 255),
        ),
        Icon::Files | Icon::Transfer => (
            Color32::from_rgb(111, 88, 49),
            Color32::from_rgb(255, 225, 157),
        ),
        Icon::Mail => (
            Color32::from_rgb(76, 74, 126),
            Color32::from_rgb(220, 214, 255),
        ),
        _ => (
            Color32::from_rgb(66, 78, 93),
            Color32::from_rgb(222, 234, 246),
        ),
    };
    p.rect_filled(Rect::from_center_size(center, vec2(43.0, 43.0)), 9, bg);
    let stroke = Stroke::new(1.7_f32, fg);
    let pt = |x, y| center + vec2(x, y);
    let box_at = |x, y, w, h| Rect::from_min_size(pt(x, y), vec2(w, h));
    let line = |a: (f32, f32), b: (f32, f32)| {
        p.line_segment([pt(a.0, a.1), pt(b.0, b.1)], stroke);
    };
    let outline = |rect: Rect, radius| {
        p.rect_stroke(rect, radius, stroke, StrokeKind::Middle);
    };
    match icon {
        Icon::Network => {
            outline(box_at(-8., -15., 16., 10.), 2);
            line((0., -5.), (0., 2.));
            line((-11., 2.), (11., 2.));
            for x in [-11., 0., 11.] {
                line((x, 2.), (x, 8.));
                outline(box_at(x - 4., 8., 8., 7.), 1);
            }
        }
        Icon::Prompt | Icon::Console => {
            outline(box_at(-15., -12., 30., 24.), 3);
            line((-10., -4.), (-5., 0.));
            line((-5., 0.), (-10., 4.));
            line((-1., 5.), (8., 5.));
            if matches!(icon, Icon::Console) {
                line((-4., 12.), (-4., 16.));
                line((-4., 16.), (8., 16.));
            }
        }
        Icon::Browser => {
            p.circle_stroke(center, 14.0, stroke);
            p.line_segment([pt(-14., 0.), pt(14., 0.)], stroke);
            p.add(egui::Shape::line(
                vec![
                    pt(0., -14.),
                    pt(-6., -8.),
                    pt(-8., 0.),
                    pt(-6., 8.),
                    pt(0., 14.),
                ],
                stroke,
            ));
            p.add(egui::Shape::line(
                vec![
                    pt(0., -14.),
                    pt(6., -8.),
                    pt(8., 0.),
                    pt(6., 8.),
                    pt(0., 14.),
                ],
                stroke,
            ));
        }
        Icon::Transfer => {
            line((-14., -7.), (12., -7.));
            line((6., -13.), (12., -7.));
            line((12., -7.), (6., -1.));
            line((14., 8.), (-12., 8.));
            line((-6., 2.), (-12., 8.));
            line((-12., 8.), (-6., 14.));
        }
        Icon::Clock => {
            p.circle_stroke(center, 14.0, stroke);
            line((0., -10.), (0., 1.));
            line((0., 1.), (7., 6.));
        }
        Icon::Log => {
            outline(box_at(-11., -15., 22., 30.), 2);
            for y in [-8., 0., 8.] {
                p.circle_filled(pt(-6., y), 1.2, fg);
                line((-2., y), (6., y));
            }
        }
        Icon::Mail => {
            outline(box_at(-15., -10., 30., 20.), 3);
            line((-14., -9.), (0., 2.));
            line((0., 2.), (14., -9.));
        }
        Icon::Monitor => {
            outline(box_at(-15., -12., 30., 24.), 3);
            for (x, h) in [(-8., 5.), (0., 11.), (8., 8.)] {
                p.rect_filled(box_at(x - 2., 7. - h, 4., h), 1, fg);
            }
        }
        Icon::Lock => {
            outline(box_at(-11., -1., 22., 15.), 2);
            p.add(egui::Shape::line(
                vec![
                    pt(-7., -1.),
                    pt(-7., -10.),
                    pt(-3., -14.),
                    pt(3., -14.),
                    pt(7., -10.),
                    pt(7., -1.),
                ],
                stroke,
            ));
            p.circle_filled(pt(0., 5.), 2.1, fg);
            line((0., 5.), (0., 10.));
        }
        Icon::Files => {
            p.add(egui::Shape::closed_line(
                vec![
                    pt(-15., -10.),
                    pt(-6., -10.),
                    pt(-3., -5.),
                    pt(15., -5.),
                    pt(15., 12.),
                    pt(-15., 12.),
                ],
                stroke,
            ));
        }
        Icon::Phone => {
            outline(box_at(-10., -16., 20., 32.), 4);
            outline(box_at(-6., -11., 12., 11.), 1);
            for x in [-4., 0., 4.] {
                for y in [5., 9.] {
                    p.circle_filled(pt(x, y), 1.1, fg);
                }
            }
        }
        Icon::Wireless => {
            for radius in [15_f32, 10., 5.] {
                let points = (0..=14)
                    .map(|i| {
                        let angle = std::f32::consts::PI * (1.25 + 0.5 * i as f32 / 14.0);
                        pt(radius * angle.cos(), radius * angle.sin() + 9.)
                    })
                    .collect();
                p.add(egui::Shape::line(points, stroke));
            }
            p.circle_filled(pt(0., 9.), 1.8, fg);
        }
    }
}
