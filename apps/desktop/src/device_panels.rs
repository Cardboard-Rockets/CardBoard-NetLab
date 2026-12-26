//! Managed device windows live in the root viewport. Native child surfaces and
//! OS-specific activation rules are deliberately avoided (notably on Wayland).
use crate::{NodeId, egui};

pub(super) fn id(node: NodeId) -> egui::Id {
    egui::Id::new(("device-control-panel", node.get()))
}

pub(super) fn layer(node: NodeId) -> egui::LayerId {
    egui::LayerId::new(egui::Order::Middle, id(node))
}

/// Do not let a root-window shortcut intercept typing/history inside a
/// managed device panel. Eguis's response lookup covers the previous pass.
pub(super) fn owns_keyboard(
    ctx: &egui::Context,
    open: &std::collections::BTreeSet<NodeId>,
) -> bool {
    ctx.memory(|m| m.focused())
        .and_then(|focused| ctx.read_response(focused))
        .is_some_and(|response| open.iter().any(|&node| layer(node) == response.layer_id))
}

/// Keep windows within the area between the global toolbar and status bar,
/// even on small displays. Offset their defaults so two PCs don't completely
/// cover one another on initial opening.
pub(super) fn window(
    name: &str,
    node: NodeId,
    area: egui::Rect,
    preferred: egui::Vec2,
) -> egui::Window<'static> {
    let available = (area.size() - egui::vec2(36.0, 40.0)).max(egui::vec2(120.0, 100.0));
    let size = preferred.min(available);
    let offset = 18.0 + ((node.get() % 6) as f32 * 25.0);
    let room = (available - size).max(egui::Vec2::ZERO);
    let pos = area.min + egui::vec2(offset.min(room.x), offset.min(room.y)) + egui::vec2(8.0, 8.0);
    egui::Window::new(format!("{name} · #{}", node.get()))
        .id(id(node))
        .default_size(size)
        .min_size(egui::vec2(355.0, 240.0).min(available))
        .max_size(available)
        .default_pos(pos)
        .constrain_to(area)
        .collapsible(false)
        .fade_in(false)
        .fade_out(false)
}
