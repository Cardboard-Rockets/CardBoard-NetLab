//! Original schematic device glyphs and a transactional, port-first cable tool.
use crate::{
    Change, Edit, Endpoint, Kind, LinkId, Locale, Medium, NodeId, Workspace, egui, services::label,
};
use egui::{Color32, FontId, Painter, Pos2, Rect, RichText, Stroke, StrokeKind, vec2};
use netlab_topology::{CopperWiring, EquipmentModel, Profile, Project};

#[derive(Default)]
pub(super) struct DiagramEdit {
    pub selected: std::collections::BTreeSet<NodeId>,
    pub marquee: Option<Marquee>,
    pub note_mode: bool,
    pub note_editor: Option<NoteEditor>,
    pub note_drag: Option<NoteDrag>,
    pub bend_drag: Option<BendDrag>,
    known_links: Option<std::collections::BTreeSet<LinkId>>,
    births: std::collections::BTreeMap<LinkId, f64>,
}

#[derive(Clone, Copy)]
pub(super) struct Marquee {
    pub start: Pos2,
    pub end: Pos2,
    pub additive: bool,
}

#[derive(Clone, Copy)]
pub(super) struct BendDrag {
    pub id: LinkId,
    pub pointer: Pos2,
    pub preview: crate::Position,
}

#[derive(Clone)]
pub(super) struct NoteDrag {
    pub id: netlab_topology::NoteId,
    pub origin: crate::Position,
    pub pointer: Pos2,
    pub preview: crate::Position,
}

pub(super) struct NoteEditor {
    pub id: Option<netlab_topology::NoteId>,
    pub position: crate::Position,
    pub text: String,
    pub failed: bool,
}

impl DiagramEdit {
    pub(super) fn observe_links(&mut self, project: &Project, now: f64) {
        let current: std::collections::BTreeSet<_> = project.links().map(|(id, _)| id).collect();
        if let Some(previous) = &self.known_links {
            for id in current.difference(previous) {
                self.births.insert(*id, now);
            }
        }
        self.births
            .retain(|id, start| current.contains(id) && now - *start < 1.15);
        self.known_links = Some(current);
    }

    pub(super) fn connecting(&self, id: LinkId, now: f64) -> Option<f32> {
        self.births
            .get(&id)
            .map(|start| ((now - start) / 1.15).clamp(0.0, 1.0) as f32)
    }

    pub(super) fn show_note_editor(
        &mut self,
        ctx: &egui::Context,
        ws: &mut Workspace,
        locale: Locale,
    ) {
        let Some(editor) = &mut self.note_editor else {
            return;
        };
        let mut open = true;
        let mut action = None;
        egui::Window::new(label(locale, "Diagram note", "Заметка на схеме"))
            .id(egui::Id::new("canvas-note-editor"))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(340.0)
            .show(ctx, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut editor.text)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY)
                        .char_limit(netlab_topology::MAX_NOTE_CHARS)
                        .hint_text(label(
                            locale,
                            "Plain text, e.g. LAN 192.168.1.0/24",
                            "Текст, например LAN 192.168.1.0/24",
                        )),
                );
                ui.weak(format!(
                    "{}/{}",
                    editor.text.chars().count(),
                    netlab_topology::MAX_NOTE_CHARS
                ));
                ui.horizontal(|ui| {
                    if ui.button(label(locale, "Save", "Сохранить")).clicked() {
                        action = Some(match editor.id {
                            Some(note) => Change::EditNote {
                                note,
                                position: editor.position,
                                text: editor.text.clone(),
                            },
                            None => Change::AddNote {
                                position: editor.position,
                                text: editor.text.clone(),
                            },
                        });
                    }
                    if let Some(id) = editor.id
                        && ui.button(label(locale, "Delete", "Удалить")).clicked()
                    {
                        action = Some(Change::RemoveNote(id));
                    }
                });
                if editor.failed {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        label(
                            locale,
                            "Enter nonempty plain text (up to 12 lines).",
                            "Введите непустой текст (до 12 строк).",
                        ),
                    );
                }
            });
        if let Some(command) = action {
            if ws.change(command) {
                open = false;
            } else {
                editor.failed = true;
            }
        }
        if !open {
            self.note_editor = None;
        }
    }
}

pub(super) fn translated(origin: crate::Position, delta: egui::Vec2) -> crate::Position {
    crate::Position {
        x: origin.x.saturating_add(delta.x.round() as i32),
        y: origin.y.saturating_add(delta.y.round() as i32),
    }
}

pub(super) fn note_card(
    painter: &Painter,
    screen: Pos2,
    scale: f32,
    text: &str,
    color: Color32,
) -> (Rect, std::sync::Arc<egui::Galley>) {
    let width = (220.0 * scale).max(64.0);
    let padding = (9.0 * scale).max(4.0);
    let galley = painter.layout(
        text.to_owned(),
        FontId::proportional((13.0 * scale).max(7.0)),
        color,
        width - padding * 2.0,
    );
    let rect = Rect::from_min_size(screen, vec2(width, galley.size().y + padding * 2.0));
    (rect, galley)
}

pub(super) fn endpoint_health(
    project: &Project,
    link: &netlab_topology::Link,
    end: Endpoint,
) -> bool {
    use netlab_topology::LinkState;
    let Some(node) = project.node(end.node) else {
        return false;
    };
    let physical = matches!(
        project.connected_state(link, end),
        Some(LinkState::Up | LinkState::PeerAdminDown | LinkState::PeerPowerOff)
    );
    if !physical {
        return false;
    }
    if node.profile != Profile::Router
        || link.medium == Medium::Console
        || !project.permits_interface_ipv4(end)
    {
        return true;
    }
    project.interface_ipv4(end, false).is_some()
        || project.interface_ipv6(end, false).is_some()
        || project
            .subinterfaces(end.node, false)
            .is_some_and(|config| {
                config
                    .interfaces()
                    .iter()
                    .any(|sub| sub.id.parent == end.port)
            })
}

pub(super) const ACTIVE_COLOR: Color32 = Color32::from_rgb(90, 209, 133);
pub(super) const INACTIVE_COLOR: Color32 = Color32::from_rgb(226, 100, 87);
pub(super) const CONNECTING_COLOR: Color32 = Color32::from_rgb(239, 162, 63);

pub(super) fn mix_color(a: Color32, b: Color32, ratio: f32) -> Color32 {
    let mix = |x: u8, y: u8| {
        (f32::from(x) + (f32::from(y) - f32::from(x)) * ratio.clamp(0.0, 1.0)).round() as u8
    };
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

pub(super) fn draw_status_path(
    painter: &Painter,
    path: CablePath,
    width: f32,
    colors: [Color32; 2],
) {
    if colors[0] == colors[1] {
        for segment in path.segments() {
            painter.line_segment(segment, Stroke::new(width, colors[0]));
        }
        return;
    }
    let span = path.length();
    if span <= 0.01 {
        return;
    }
    let mut distance = 0.0;
    for [a, b] in path.segments() {
        let length = a.distance(b);
        let steps = ((length / span) * 24.0).ceil().max(1.0) as usize;
        for i in 0..steps {
            let from = i as f32 / steps as f32;
            let to = (i + 1) as f32 / steps as f32;
            let color = mix_color(
                colors[0],
                colors[1],
                (distance + length * (from + to) * 0.5) / span,
            );
            painter.line_segment(
                [a + (b - a) * from, a + (b - a) * to],
                Stroke::new(width, color),
            );
        }
        distance += length;
    }
}

pub(super) fn device_hover(ui: &mut egui::Ui, ws: &Workspace, id: NodeId, locale: Locale) {
    let Some(node) = ws.topology.node(id) else {
        return;
    };
    ui.strong(&node.name);
    ui.separator();
    egui::ScrollArea::vertical()
        .max_height(380.0)
        .show(ui, |ui| {
            egui::Grid::new(("canvas-interface-hover", id.get()))
                .striped(true)
                .show(ui, |ui| {
                    ui.strong(label(locale, "Interface", "Интерфейс"));
                    ui.strong(label(locale, "Status", "Состояние"));
                    ui.strong(label(locale, "Address", "Адрес"));
                    ui.end_row();
                    for (port, descriptor) in node.ports().iter() {
                        let end = Endpoint { node: id, port };
                        ui.monospace(descriptor.name);
                        let state = ws.topology.link_state(end);
                        let up = state == Some(netlab_topology::LinkState::Up);
                        let configured = ws
                            .topology
                            .link_at(end)
                            .is_none_or(|(_, link)| endpoint_health(&ws.topology, link, end));
                        let status = if up && !configured {
                            label(locale, "No IP", "Нет IP")
                        } else {
                            state.map_or("—", |s| locale.get(crate::link_state_label(s)))
                        };
                        ui.colored_label(
                            if up && configured {
                                ACTIVE_COLOR
                            } else {
                                INACTIVE_COLOR
                            },
                            status,
                        );
                        let mut ips = Vec::new();
                        if let Some(ip) = ws.topology.interface_ipv4(end, false) {
                            ips.push(format!("{}/{}", ip.address(), ip.prefix()));
                        } else if port == 0 && node.profile != Profile::Router {
                            if let Some(lease) = ws.dhcp_address(id) {
                                ips.push(format!(
                                    "{}/{} (DHCP)",
                                    lease.lease.address, lease.prefix
                                ));
                            } else if let Some(ip) = ws.topology.host_ipv4(id, false) {
                                ips.push(format!("{}/{}", ip.address(), ip.prefix()));
                            }
                        }
                        if let Some(ipv6) = ws.topology.interface_ipv6(end, false) {
                            ips.extend(
                                ipv6.addresses().map(|ip| {
                                    format!("{}/{}", ip.address(), ip.network().prefix())
                                }),
                            );
                        }
                        ui.label(if ips.is_empty() {
                            "—".to_owned()
                        } else {
                            ips.join("\n")
                        });
                        ui.end_row();
                    }
                    if let Some(config) = ws.topology.subinterfaces(id, false) {
                        for sub in config.interfaces() {
                            let end = Endpoint {
                                node: id,
                                port: sub.id.parent,
                            };
                            let parent = node.port(end.port).map_or("?", |p| p.name);
                            ui.monospace(format!("{parent}.{}", u16::from(sub.id.vlan)));
                            let state = ws.topology.link_state(end);
                            ui.colored_label(
                                if state == Some(netlab_topology::LinkState::Up) {
                                    ACTIVE_COLOR
                                } else {
                                    INACTIVE_COLOR
                                },
                                state.map_or("—", |state| {
                                    locale.get(crate::link_state_label(state))
                                }),
                            );
                            ui.label(format!("{}/{}", sub.ipv4.address(), sub.ipv4.prefix()));
                            ui.end_row();
                        }
                    }
                    if let Some(config) = ws.topology.switch_interfaces(id, false) {
                        for svi in config.interfaces() {
                            ui.monospace(format!("Vlan{}", u16::from(svi.vlan)));
                            ui.colored_label(
                                if svi.enabled {
                                    ACTIVE_COLOR
                                } else {
                                    INACTIVE_COLOR
                                },
                                if svi.enabled {
                                    label(locale, "Admin enabled", "Админ. включён")
                                } else {
                                    label(locale, "Admin disabled", "Админ. выключен")
                                },
                            );
                            ui.label(format!("{}/{}", svi.ipv4.address(), svi.ipv4.prefix()));
                            ui.end_row();
                        }
                    }
                });
        });
}

/// Camera state is independent of topology bounds and never modifies a project.
/// Translation uses logical egui points; world positions and saved topology stay unchanged.
#[derive(Clone, Copy, Debug)]
pub(super) struct Camera {
    pub(super) zoom: f32,
    translation: egui::Vec2,
    viewport: Option<Rect>,
    drag: Option<CameraDrag>,
    pub(super) fit_next: bool,
}

#[derive(Clone, Copy, Debug)]
struct CameraDrag {
    button: egui::PointerButton,
    pointer: Pos2,
}

impl Default for Camera {
    fn default() -> Self {
        Self {
            zoom: 1.0,
            translation: egui::Vec2::ZERO,
            viewport: None,
            drag: None,
            fit_next: false,
        }
    }
}

impl Camera {
    const MIN_ZOOM: f32 = 0.12;
    const MAX_ZOOM: f32 = 4.0;

    #[cfg(test)]
    pub(super) fn viewport_for_test(self) -> Rect {
        self.viewport.expect("canvas initialized")
    }

    pub(super) fn origin(self, viewport: Rect) -> Pos2 {
        viewport.min + self.translation
    }

    pub(super) fn world_at(self, viewport: Rect, screen: Pos2) -> egui::Vec2 {
        (screen - self.origin(viewport)) / self.zoom
    }

    pub(super) fn screen_at(self, viewport: Rect, world: egui::Vec2) -> Pos2 {
        self.origin(viewport) + world * self.zoom
    }

    #[cfg(test)]
    pub(super) fn visible_world(self, viewport: Rect) -> Rect {
        Rect::from_min_max(
            self.world_at(viewport, viewport.min).to_pos2(),
            self.world_at(viewport, viewport.max).to_pos2(),
        )
    }

    pub(super) fn center_on(&mut self, viewport: Rect, world: egui::Vec2) {
        self.translation = viewport.center() - viewport.min - world * self.zoom;
    }

    pub(super) fn fit(&mut self, viewport: Rect, bounds: Rect) {
        if bounds.is_positive() {
            let available = (viewport.size() - vec2(36.0, 36.0)).max(vec2(48.0, 48.0));
            self.zoom = (available.x / bounds.width())
                .min(available.y / bounds.height())
                .clamp(Self::MIN_ZOOM, 1.0);
            self.center_on(viewport, bounds.center().to_vec2());
        }
        self.fit_next = false;
    }

    fn zoom_at(&mut self, rect: Rect, anchor: Pos2, zoom: f32) {
        if !zoom.is_finite() || !anchor.is_finite() {
            return;
        }
        let world = self.world_at(rect, anchor);
        self.zoom = zoom.clamp(Self::MIN_ZOOM, Self::MAX_ZOOM);
        self.translation = anchor - rect.min - world * self.zoom;
    }

    pub(super) fn toolbar_zoom(&mut self, zoom: f32) {
        if let Some(viewport) = self.viewport {
            self.zoom_at(viewport, viewport.center(), zoom);
        } else {
            self.zoom = zoom.clamp(Self::MIN_ZOOM, Self::MAX_ZOOM);
        }
    }

    pub(super) fn stop_pan(&mut self) {
        self.drag = None;
    }

    /// Both raw device events and deterministic tests go through the same camera path.
    fn process_event(
        &mut self,
        rect: Rect,
        event: &egui::Event,
        hover: Option<Pos2>,
        accepts: impl Fn(Pos2) -> bool,
        space: bool,
    ) -> bool {
        match *event {
            egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                ..
            } if accepts(pos)
                && (matches!(
                    button,
                    egui::PointerButton::Middle | egui::PointerButton::Secondary
                ) || (button == egui::PointerButton::Primary && space)) =>
            {
                self.drag = Some(CameraDrag {
                    button,
                    pointer: pos,
                });
                true
            }
            egui::Event::PointerButton {
                pos,
                button,
                pressed: false,
                ..
            } if self.drag.is_some_and(|drag| drag.button == button) => {
                if let Some(drag) = self.drag.take() {
                    self.pan_by(pos - drag.pointer);
                }
                true
            }
            egui::Event::PointerMoved(pos) if self.drag.is_some() => {
                if let Some(drag) = self.drag.as_mut() {
                    let delta = pos - drag.pointer;
                    drag.pointer = pos;
                    self.pan_by(delta);
                }
                true
            }
            egui::Event::PointerGone | egui::Event::WindowFocused(false) => {
                let was_panning = self.drag.is_some();
                self.stop_pan();
                was_panning
            }
            egui::Event::MouseWheel {
                unit,
                delta,
                modifiers,
            } => {
                let Some(anchor) = hover.filter(|p| accepts(*p)) else {
                    return false;
                };
                if !delta.is_finite() || delta == egui::Vec2::ZERO {
                    return false;
                }
                let force_zoom = modifiers.ctrl || modifiers.command;
                // Winit uses pixel/Point events for two-finger trackpad scrolling,
                // discrete Line/Page deltas for conventional mouse-wheel steps.
                if unit == egui::MouseWheelUnit::Point && !force_zoom {
                    self.pan_by(delta);
                } else {
                    let strength = match unit {
                        egui::MouseWheelUnit::Point => 0.008,
                        egui::MouseWheelUnit::Line => 0.18,
                        egui::MouseWheelUnit::Page => 0.45,
                    };
                    if delta.y.abs() > f32::EPSILON {
                        let factor = (delta.y * strength).clamp(-4.0, 4.0).exp();
                        self.zoom_at(rect, anchor, self.zoom * factor);
                    }
                    if delta.x.abs() > f32::EPSILON && !force_zoom {
                        self.pan_by(vec2(delta.x * 32.0, 0.0));
                    }
                }
                true
            }
            egui::Event::Zoom(factor) => {
                let Some(anchor) = hover.filter(|p| accepts(*p)) else {
                    return false;
                };
                if !factor.is_finite() || factor <= 0.0 || factor == 1.0 {
                    return false;
                }
                self.zoom_at(rect, anchor, self.zoom * factor);
                true
            }
            _ => false,
        }
    }

    fn pan_by(&mut self, delta: egui::Vec2) {
        if delta.is_finite() {
            self.translation += delta;
            // Finite protection only, no topology/layout bounds. The signed i32
            // model position space remains available in either direction.
            self.translation = self
                .translation
                .clamp(vec2(-1.0e10, -1.0e10), vec2(1.0e10, 1.0e10));
        }
    }

    /// The canvas is the only surface consuming navigation gestures.
    pub(super) fn handle(&mut self, ui: &egui::Ui, rect: Rect, enabled: bool) -> bool {
        self.viewport = Some(rect);
        if !enabled {
            self.stop_pan();
            return false;
        }
        let (events, hover, space) = ui.input(|i| {
            (
                i.events.clone(),
                i.pointer.hover_pos(),
                i.key_down(egui::Key::Space),
            )
        });
        let accepts = |p: Pos2| rect.contains(p) && ui.ctx().layer_id_at(p) == Some(ui.layer_id());
        let mut used = self.drag.is_some();
        for event in &events {
            used |= self.process_event(rect, event, hover, accepts, space);
        }
        if self.drag.is_some() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        } else if space && hover.is_some_and(accepts) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
        }
        used
    }

    /// Keep the initial grid placement when visible; otherwise add in the
    /// current viewport instead of silently placing off-screen at world origin.
    #[cfg(test)]
    pub(super) fn placement(self, project: &Project) -> Option<crate::Position> {
        let view = self.visible_world(self.viewport?);
        if !view.is_positive() || self.fit_next {
            return None;
        }
        let count = project.nodes().count() as i32;
        let default = crate::Position {
            x: 16 + (count % 3) * 142,
            y: 16 + (count / 3) * 85,
        };
        let footprint = |p: crate::Position| {
            Rect::from_min_size(egui::pos2(p.x as f32, p.y as f32), CANVAS_TILE)
        };
        let free = |p| {
            !project.nodes().any(|(_, node)| {
                footprint(p)
                    .expand(5.0)
                    .intersects(footprint(node.position))
            })
        };
        if view.contains_rect(footprint(default)) && free(default) {
            return None;
        }
        let center = view.center().to_vec2() - CANVAS_TILE * 0.5;
        let around = |x: i32, y: i32| crate::Position {
            x: (center.x + x as f32 * 142.0).round() as i32,
            y: (center.y + y as f32 * 85.0).round() as i32,
        };
        for radius in 0_i32..=8 {
            for y in -radius..=radius {
                for x in -radius..=radius {
                    if x.abs().max(y.abs()) != radius {
                        continue;
                    }
                    let choice = around(x, y);
                    if view.contains_rect(footprint(choice)) && free(choice) {
                        return Some(choice);
                    }
                }
            }
        }
        Some(around(0, 0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cable {
    Auto,
    Straight,
    Crossover,
    Serial,
    Fiber,
    Console,
}

impl Cable {
    pub(super) const ALL: [Self; 6] = [
        Self::Auto,
        Self::Straight,
        Self::Crossover,
        Self::Serial,
        Self::Fiber,
        Self::Console,
    ];

    fn medium(self) -> Option<Medium> {
        match self {
            Self::Auto => None,
            Self::Straight | Self::Crossover => Some(Medium::Copper),
            Self::Serial => Some(Medium::Serial),
            Self::Fiber => Some(Medium::Fiber),
            Self::Console => Some(Medium::Console),
        }
    }

    fn wiring(self) -> CopperWiring {
        match self {
            Self::Straight => CopperWiring::StraightThrough,
            Self::Crossover => CopperWiring::Crossover,
            _ => CopperWiring::Auto,
        }
    }

    pub(super) fn caption(self, locale: Locale) -> &'static str {
        match self {
            Self::Auto => label(locale, "Automatic", "Автовыбор"),
            Self::Straight => label(locale, "Straight-through", "Прямой медный"),
            Self::Crossover => label(locale, "Crossover", "Перекрёстный"),
            Self::Serial => "Serial",
            Self::Fiber => label(locale, "Fiber optic", "Оптоволокно"),
            Self::Console => label(locale, "Console", "Консольный"),
        }
    }

    pub(super) fn color(self) -> Color32 {
        match self {
            Self::Auto => Color32::from_rgb(201, 154, 62),
            Self::Straight | Self::Crossover => medium_color(Medium::Copper),
            Self::Serial => medium_color(Medium::Serial),
            Self::Fiber => medium_color(Medium::Fiber),
            Self::Console => medium_color(Medium::Console),
        }
    }

    fn accepts(self, medium: Medium) -> bool {
        self.medium().is_none_or(|selected| selected == medium)
    }
}

pub(super) fn medium_color(medium: Medium) -> Color32 {
    match medium {
        Medium::Copper => Color32::from_rgb(42, 152, 130),
        Medium::Serial => Color32::from_rgb(205, 117, 64),
        Medium::Fiber => Color32::from_rgb(182, 109, 193),
        Medium::Console => Color32::from_rgb(99, 144, 222),
    }
}

/// Preserve the modifier of the actual primary-button click. Some backends
/// deliver the key-up before the pointer-up (or only report modifiers in the
/// pointer event), so sampling the frame's global modifiers alone loses Shift.
#[derive(Default)]
pub(super) struct ShiftClick {
    pressed: bool,
    during_press: bool,
}

impl ShiftClick {
    pub(super) fn observe(&mut self, input: &egui::InputState) -> bool {
        let mut repeat = input.modifiers.shift;
        if self.pressed && input.modifiers.shift {
            self.during_press = true;
        }
        for event in &input.events {
            match event {
                egui::Event::PointerButton {
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    self.pressed = true;
                    self.during_press = modifiers.shift || input.modifiers.shift;
                }
                egui::Event::PointerButton {
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers,
                    ..
                } => {
                    repeat |= modifiers.shift || self.during_press;
                    self.pressed = false;
                    self.during_press = false;
                }
                egui::Event::Key { modifiers, .. } if self.pressed => {
                    self.during_press |= modifiers.shift;
                }
                egui::Event::PointerGone | egui::Event::WindowFocused(false) => {
                    self.pressed = false;
                    self.during_press = false;
                }
                _ => {}
            }
        }
        repeat
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Placement {
    pub(super) kind: Kind,
    pub(super) model: Option<EquipmentModel>,
    pub(super) layout: Option<netlab_topology::CustomLayout>,
}

impl Placement {
    pub(super) fn position(camera: Camera, viewport: Rect, pointer: Pos2) -> crate::Position {
        let world = camera.world_at(viewport, pointer) - CANVAS_TILE * 0.5;
        crate::Position {
            x: world.x.round() as i32,
            y: world.y.round() as i32,
        }
    }

    pub(super) fn place(
        self,
        workspace: &mut Workspace,
        position: crate::Position,
        repeat: bool,
        selected: &mut Option<Self>,
    ) -> bool {
        if workspace.add_equipment(self.kind, self.model, self.layout, Some(position)) {
            if !repeat {
                *selected = None;
            }
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Picker {
    node: NodeId,
    anchor: Pos2,
    repeat: bool,
}

#[derive(Default)]
pub(super) struct CableTool {
    pub(super) cable: Option<Cable>,
    pub(super) source: Option<Endpoint>,
    auto_source: Option<NodeId>,
    picker: Option<Picker>,
    failed: bool,
}

impl CableTool {
    pub(super) fn active(&self) -> bool {
        self.cable.is_some()
    }
    pub(super) fn cancel(&mut self) {
        *self = Self::default();
    }
    pub(super) fn choose(&mut self, cable: Cable) {
        let was_active = self.cable == Some(cable);
        self.cancel();
        if !was_active {
            self.cable = Some(cable);
        }
    }

    pub(super) fn open_picker(&mut self, node: NodeId, anchor: Pos2, repeat: bool) {
        if self.active() {
            self.failed = false;
            self.picker = Some(Picker {
                node,
                anchor,
                repeat,
            });
        }
    }

    pub(super) fn source_node(&self) -> Option<NodeId> {
        self.auto_source.or(self.source.map(|end| end.node))
    }

    fn finish(&mut self, repeat: bool) {
        let cable = self.cable;
        self.cancel();
        if repeat {
            self.cable = cable;
        }
    }

    pub(super) fn picking(&self) -> bool {
        self.picker.is_some()
    }

    pub(super) fn reconcile(&mut self, topology: &Project) {
        if self
            .auto_source
            .is_some_and(|node| available_ports(topology, node, Cable::Auto, None).is_empty())
        {
            self.auto_source = None;
            self.picker = None;
        }
        if self.source.is_some_and(|end| {
            topology
                .node(end.node)
                .and_then(|node| node.port(end.port))
                .is_none()
                || !topology.is_port_free(end)
        }) {
            self.source = None;
            self.picker = None;
        }
        if self
            .picker
            .is_some_and(|picker| topology.node(picker.node).is_none())
        {
            self.picker = None;
        }
    }

    pub(super) fn hint(&self, locale: Locale, topology: &Project) -> String {
        let Some(cable) = self.cable else {
            return label(
                locale,
                "Select a device to inspect; double-click to open.",
                "Выберите устройство; двойной щелчок откроет его.",
            )
            .into();
        };
        let prompt = if self.failed && cable == Cable::Auto {
            label(
                locale,
                "No free compatible ports; select another device.",
                "Нет свободных совместимых портов; выберите другое устройство.",
            )
            .into()
        } else if let Some(node) = self.auto_source {
            format!(
                "{}  ->  {}",
                topology.node(node).map_or("?", |n| n.name.as_str()),
                label(
                    locale,
                    "Select another device",
                    "Выберите второе устройство"
                )
            )
        } else if let Some(source) = self.source {
            let node = topology.node(source.node);
            let name = node.map_or("?", |n| n.name.as_str());
            let port = node
                .and_then(|n| n.port(source.port))
                .map_or("?", |p| p.name);
            format!(
                "{name} / {port}  ->  {}",
                label(
                    locale,
                    "Select another device",
                    "Выберите второе устройство"
                )
            )
        } else {
            label(
                locale,
                "Select the first device",
                "Выберите первое устройство",
            )
            .into()
        };
        format!(
            "{}  ·  {}  ·  {}",
            cable.caption(locale),
            prompt,
            label(locale, "Shift: repeat", "Shift: повтор")
        )
    }

    /// Popup state is presentation-only. The model changes only on successful second selection.
    pub(super) fn show_picker(
        &mut self,
        ctx: &egui::Context,
        workspace: &mut Workspace,
        locale: Locale,
        repeat_click: bool,
    ) -> Option<LinkId> {
        let (Some(cable), Some(picker)) = (self.cable, self.picker) else {
            return None;
        };
        let repeat = picker.repeat || repeat_click;
        if cable == Cable::Auto {
            return self.select_auto(workspace, picker.node, repeat);
        }
        let Some(node) = workspace.topology.node(picker.node) else {
            self.picker = None;
            return None;
        };
        let options = available_ports(&workspace.topology, picker.node, cable, self.source);
        let mut open = true;
        let mut selected = None;
        egui::Window::new(label(locale, "Select port", "Выберите порт"))
            .id(egui::Id::new("connection-port-picker"))
            .fixed_pos(picker.anchor + vec2(12.0, 12.0))
            .constrain(true)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .default_width(230.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(&node.name).strong());
                ui.label(
                    RichText::new(cable.caption(locale))
                        .strong()
                        .color(cable.color()),
                );
                ui.separator();
                if options.is_empty() {
                    ui.label(label(
                        locale,
                        "No free compatible ports on this device.",
                        "Нет свободных совместимых портов.",
                    ));
                }
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        for (end, descriptor) in &options {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 26.0],
                                    egui::Button::new(RichText::new(descriptor.name).monospace())
                                        .frame(false),
                                )
                                .clicked()
                            {
                                selected = Some(*end);
                            }
                        }
                    });
                if self.failed {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        label(
                            locale,
                            "Connection rejected; choose another port.",
                            "Не удалось соединить; выберите другой порт.",
                        ),
                    );
                }
            });
        if !open {
            self.picker = None;
        }
        selected.and_then(|end| self.select_port(workspace, end, repeat))
    }

    fn select_auto(
        &mut self,
        workspace: &mut Workspace,
        node: NodeId,
        repeat: bool,
    ) -> Option<LinkId> {
        self.picker = None;
        if let Some(source) = self.auto_source {
            if let Some((a, b)) = automatic_pair(&workspace.topology, source, node)
                && let Some(id) = connect(workspace, Cable::Auto, a, b)
            {
                self.finish(repeat);
                return Some(id);
            }
            self.failed = true;
        } else if available_ports(&workspace.topology, node, Cable::Auto, None).is_empty() {
            self.failed = true;
        } else {
            self.auto_source = Some(node);
            self.failed = false;
        }
        None
    }

    fn select_port(
        &mut self,
        workspace: &mut Workspace,
        end: Endpoint,
        repeat: bool,
    ) -> Option<LinkId> {
        let (Some(cable), Some(picker)) = (self.cable, self.picker) else {
            return None;
        };
        if end.node != picker.node
            || !available_ports(&workspace.topology, picker.node, cable, self.source)
                .iter()
                .any(|(candidate, _)| *candidate == end)
        {
            self.failed = true;
            return None;
        }
        if let Some(a) = self.source {
            if let Some(id) = connect(workspace, cable, a, end) {
                self.finish(repeat || picker.repeat);
                return Some(id);
            }
            self.failed = true;
        } else {
            self.source = Some(end);
            self.picker = None;
        }
        None
    }
}

fn available_ports(
    project: &Project,
    node_id: NodeId,
    cable: Cable,
    source: Option<Endpoint>,
) -> Vec<(Endpoint, &'static netlab_topology::PortDescriptor)> {
    let Some(node) = project.node(node_id) else {
        return Vec::new();
    };
    let source_port = source.and_then(|end| {
        let device = project.node(end.node)?;
        Some((end, device.profile, device.port(end.port)?.medium))
    });
    if source.is_some() && source_port.is_none() {
        return Vec::new();
    }
    node.ports()
        .iter()
        .filter_map(|(port, descriptor)| {
            let endpoint = Endpoint {
                node: node_id,
                port,
            };
            if !cable.accepts(descriptor.medium) || !project.is_port_free(endpoint) {
                return None;
            }
            if let Some((a, profile, medium)) = source_port
                && (a.node == node_id
                    || medium != descriptor.medium
                    || (medium == Medium::Console
                        && ((profile == Profile::Computer) == (node.profile == Profile::Computer))))
            {
                return None;
            }
            Some((endpoint, descriptor))
        })
        .collect()
}

/// Choose only free pairs that the explicit picker would accept. Prioritize
/// data Ethernet, then fiber/serial, and use console only as a last resort.
fn automatic_pair(project: &Project, from: NodeId, to: NodeId) -> Option<(Endpoint, Endpoint)> {
    if from == to {
        return None;
    }
    let from_node = project.node(from)?;
    let to_node = project.node(to)?;
    let phone_rank = |node: &netlab_topology::Node, peer: &netlab_topology::Node, port: u16| {
        if node.model == Some(EquipmentModel::IpPhone) {
            let preferred = if peer.profile == Profile::Computer
                && peer.model != Some(EquipmentModel::IpPhone)
            {
                1
            } else {
                0
            };
            u8::from(port != preferred)
        } else {
            0
        }
    };
    available_ports(project, from, Cable::Auto, None)
        .into_iter()
        .flat_map(|(a, descriptor)| {
            available_ports(project, to, Cable::Auto, Some(a))
                .into_iter()
                .map(move |(b, _)| {
                    let medium_rank = match descriptor.medium {
                        Medium::Copper => 0,
                        Medium::Fiber => 1,
                        Medium::Serial => 2,
                        Medium::Console => 3,
                    };
                    let rank = (
                        medium_rank,
                        phone_rank(from_node, to_node, a.port)
                            + phone_rank(to_node, from_node, b.port),
                        a.port,
                        b.port,
                    );
                    (rank, a, b)
                })
        })
        .min_by_key(|(rank, _, _)| *rank)
        .map(|(_, a, b)| (a, b))
}

fn connect(workspace: &mut Workspace, cable: Cable, a: Endpoint, b: Endpoint) -> Option<LinkId> {
    if !available_ports(&workspace.topology, a.node, cable, None)
        .iter()
        .any(|(end, _)| *end == a)
        || !available_ports(&workspace.topology, b.node, cable, Some(a))
            .iter()
            .any(|(end, _)| *end == b)
    {
        return None;
    }
    // Connect + copper pin pairing are one history entry and one committed revision.
    let mut next = workspace.topology.clone();
    let Edit::LinkAdded(id) = next
        .apply(Change::Connect {
            a,
            b,
            cable: cable.medium(),
        })
        .ok()?
    else {
        return None;
    };
    if cable.wiring() != CopperWiring::Auto {
        next.apply(Change::SetCopperWiring {
            link: id,
            wiring: cable.wiring(),
        })
        .ok()?;
    }
    let previous = std::mem::replace(&mut workspace.topology, next);
    workspace.record_if_changed(previous);
    Some(id)
}

pub(super) fn cable_button(
    ui: &mut egui::Ui,
    cable: Cable,
    locale: Locale,
    active: bool,
) -> egui::Response {
    let icon_id = ui.id().with("cable-icon");
    let button = egui::Button::new((
        egui::Atom::custom(icon_id, vec2(23.0, 17.0)),
        RichText::new(cable.caption(locale)).size(12.0),
        egui::Atom::grow(),
    ))
    .min_size(vec2(ui.available_width(), 25.0))
    .selected(active)
    .frame_when_inactive(active)
    .truncate()
    .atom_ui(ui);
    let Some(rect) = button.rect(icon_id) else {
        return button.response;
    };
    let p = ui.painter();
    let color = cable.color();
    if cable == Cable::Crossover {
        p.line_segment(
            [
                rect.left_top() + vec2(3.0, 3.0),
                rect.right_bottom() - vec2(3.0, 3.0),
            ],
            Stroke::new(1.6_f32, color),
        );
        p.line_segment(
            [
                rect.left_bottom() + vec2(3.0, -3.0),
                rect.right_top() + vec2(-3.0, 3.0),
            ],
            Stroke::new(1.6_f32, color),
        );
    } else {
        let a = rect.left_center() + vec2(2.0, 0.0);
        let b = rect.right_center() - vec2(2.0, 0.0);
        p.line_segment([a, b], Stroke::new(2.0_f32, color));
        p.circle_filled(a, 2.8, color);
        p.circle_filled(b, 2.8, color);
    }
    button.response
}

/// Original shape-only glyphs. Distinct silhouettes survive small zoom levels and grayscale.
pub(super) fn device_glyph(
    p: &Painter,
    rect: Rect,
    kind: Kind,
    model: Option<EquipmentModel>,
    foreground: Color32,
    dark: bool,
) {
    let center = rect.center();
    let scale = (rect.width() / 64.0).min(rect.height() / 42.0);
    let at = |x: f32, y: f32| center + vec2(x, y) * scale;
    let box_at = |x: f32, y: f32, w: f32, h: f32| Rect::from_min_max(at(x, y), at(x + w, y + h));
    // Charcoal/navy chassis; coloured accent and LED remain semantic in both themes.
    let base = if dark {
        Color32::from_rgb(43, 55, 66)
    } else {
        Color32::from_rgb(231, 238, 244)
    };
    let glass = if dark {
        Color32::from_rgb(17, 34, 43)
    } else {
        Color32::from_rgb(205, 222, 233)
    };
    let ink = if dark {
        Color32::from_rgb(163, 187, 202)
    } else {
        Color32::from_rgb(56, 80, 96)
    };
    let edge = Stroke::new((1.25 * scale).max(0.7), ink);
    let accent = if dark {
        foreground
    } else {
        foreground.gamma_multiply(0.68)
    };
    let body = |r: Rect, radius: u8| p.rect(r, radius, base, edge, StrokeKind::Inside);
    let line = |a: Pos2, b: Pos2| p.line_segment([a, b], edge);
    if model == Some(EquipmentModel::Laptop) {
        body(box_at(-24.0, -18.0, 48.0, 29.0), 3);
        p.rect_filled(box_at(-21.0, -15.0, 42.0, 22.0), 2, glass);
        p.circle_filled(at(0.0, -16.8), 0.9 * scale, accent);
        p.add(egui::Shape::convex_polygon(
            vec![
                at(-25.0, 10.0),
                at(25.0, 10.0),
                at(31.0, 18.0),
                at(-31.0, 18.0),
            ],
            base,
            edge,
        ));
        p.rect_filled(box_at(-8.0, 12.0, 16.0, 2.5), 1, ink);
        p.circle_filled(at(26.0, 15.0), 1.4 * scale, accent);
    } else if model == Some(EquipmentModel::Smartphone) {
        body(box_at(-13.0, -21.0, 26.0, 42.0), 6);
        p.rect_filled(box_at(-10.0, -16.0, 20.0, 32.0), 3, glass);
        p.rect_filled(box_at(-3.0, -19.0, 6.0, 1.5), 1, ink);
        p.rect_filled(box_at(-5.0, 18.0, 10.0, 1.3), 1, ink);
        p.line_segment(
            [at(-6.0, -7.0), at(0.0, -10.0)],
            Stroke::new((1.5 * scale).max(0.7), accent),
        );
        p.line_segment(
            [at(0.0, -10.0), at(6.0, -7.0)],
            Stroke::new((1.5 * scale).max(0.7), accent),
        );
        p.circle_filled(at(0.0, -3.0), 1.5 * scale, accent);
    } else if model == Some(EquipmentModel::WirelessAccessPoint) {
        body(box_at(-25.0, 0.0, 50.0, 15.0), 5);
        for x in [-19.0, 19.0] {
            line(at(x, 0.0), at(x, -15.0));
        }
        for r in [7.0_f32, 13.0] {
            p.line_segment(
                [at(-r, -9.0), at(0.0, -15.0 - r * 0.25)],
                Stroke::new((1.5 * scale).max(0.7), accent),
            );
            p.line_segment(
                [at(0.0, -15.0 - r * 0.25), at(r, -9.0)],
                Stroke::new((1.5 * scale).max(0.7), accent),
            );
        }
        p.circle_filled(at(0.0, -6.0), 2.0 * scale, accent);
        p.circle_filled(at(18.0, 8.0), 1.8 * scale, accent);
    } else if model == Some(EquipmentModel::InternetCloud) {
        let outline = |p: &Painter, color: Color32, growth: f32| {
            for (x, y, radius) in [
                (-19.0, 2.0, 11.0),
                (-7.0, -7.0, 15.0),
                (9.0, -8.0, 13.0),
                (22.0, 2.0, 9.5),
            ] {
                p.circle_filled(at(x, y), (radius + growth) * scale, color);
            }
            p.rect_filled(
                box_at(-19.0 - growth, 0.0, 41.0 + 2.0 * growth, 12.0 + growth),
                3,
                color,
            );
        };
        outline(p, ink, 1.15);
        outline(p, base, 0.0);
        p.circle_stroke(
            at(0.0, 2.0),
            9.0 * scale,
            Stroke::new(scale.max(0.7), accent),
        );
        line(at(-8.0, 2.0), at(8.0, 2.0));
        line(at(0.0, -7.0), at(0.0, 11.0));
    } else if model == Some(EquipmentModel::IpPhone) {
        body(box_at(-24.0, -18.0, 48.0, 36.0), 4);
        p.rect_filled(box_at(-8.0, -13.0, 24.0, 10.0), 1, glass);
        p.rect_filled(box_at(-21.0, -13.0, 9.0, 25.0), 4, ink);
        p.rect_filled(box_at(-19.0, -10.0, 5.0, 19.0), 3, base);
        for row in 0..3 {
            for col in 0..3 {
                p.rect_filled(
                    box_at(-5.0 + col as f32 * 7.0, 2.0 + row as f32 * 5.0, 4.0, 3.0),
                    1,
                    accent,
                );
            }
        }
    } else {
        match kind {
            Kind::Pc => {
                body(box_at(-31.0, -20.0, 43.0, 30.0), 3);
                p.rect_filled(box_at(-27.0, -16.0, 35.0, 22.0), 2, glass);
                p.line_segment(
                    [at(-24.0, -10.0), at(-6.0, -10.0)],
                    Stroke::new(scale.max(0.7), accent),
                );
                p.rect_filled(box_at(-12.0, 10.0, 5.0, 8.0), 0, ink);
                p.rect_filled(box_at(-21.0, 17.0, 24.0, 3.0), 1, ink);
                body(box_at(16.0, -17.0, 15.0, 36.0), 2);
                p.rect_filled(box_at(19.0, -12.0, 9.0, 3.0), 1, glass);
                p.circle_filled(at(23.5, 12.0), 2.1 * scale, accent);
            }
            Kind::Server => {
                body(box_at(-18.0, -21.0, 36.0, 42.0), 3);
                for y in [-16.0, -5.0, 6.0] {
                    p.rect_filled(box_at(-13.0, y, 26.0, 7.0), 1, glass);
                    p.circle_filled(at(9.0, y + 3.5), 2.0 * scale, accent);
                    line(at(-10.0, y + 3.5), at(3.0, y + 3.5));
                }
            }
            Kind::Router => {
                body(box_at(-29.0, -14.0, 58.0, 29.0), 7);
                p.rect_filled(box_at(-24.0, 6.0, 48.0, 5.0), 2, glass);
                for x in [-17.0, -9.0, -1.0, 7.0, 15.0] {
                    p.circle_filled(at(x, 8.5), 1.5 * scale, accent);
                }
                for (a, b) in [
                    (at(-16.0, -5.0), at(16.0, -5.0)),
                    (at(0.0, -11.0), at(0.0, 3.0)),
                ] {
                    p.arrow(a, b - a, Stroke::new((1.6 * scale).max(0.8), accent));
                }
            }
            Kind::Switch | Kind::Hub | Kind::Repeater | Kind::Bridge => {
                let w = if kind == Kind::Switch { 58.0 } else { 47.0 };
                body(box_at(-w / 2.0, -11.0, w, 24.0), 3);
                let n = match kind {
                    Kind::Switch => 6,
                    Kind::Hub => 4,
                    _ => 2,
                };
                let x = -(n as f32 * 7.0) / 2.0;
                for i in 0..n {
                    let px = x + i as f32 * 7.0;
                    p.rect_filled(box_at(px, -1.0, 5.0, 8.0), 1, glass);
                    p.circle_filled(at(px + 2.5, -5.0), 1.4 * scale, accent);
                }
                if kind == Kind::Bridge || kind == Kind::Repeater {
                    p.arrow(
                        at(-13.0, -17.0),
                        vec2(26.0 * scale, 0.0),
                        Stroke::new(scale.max(0.7), accent),
                    );
                } else if kind == Kind::Hub {
                    p.circle_stroke(
                        at(0.0, -17.0),
                        4.0 * scale,
                        Stroke::new(scale.max(0.7), accent),
                    );
                }
            }
        }
    }
}

pub(super) fn device_button(
    ui: &mut egui::Ui,
    kind: Kind,
    model: Option<EquipmentModel>,
    caption: &str,
    tooltip: &str,
) -> egui::Response {
    let icon_id = ui.id().with("device-glyph");
    let button = egui::Button::new((
        egui::Atom::custom(icon_id, vec2(37.0, 27.0)),
        RichText::new(caption).size(13.0),
        egui::Atom::grow(),
    ))
    .min_size(vec2(ui.available_width(), 31.0))
    .frame_when_inactive(false)
    .wrap()
    .atom_ui(ui);
    if let Some(glyph) = button.rect(icon_id) {
        device_glyph(
            ui.painter(),
            glyph,
            kind,
            model,
            kind.color(),
            ui.visuals().dark_mode,
        );
    }
    button.response.on_hover_text(tooltip)
}

/// A deterministic lane inside the bundle formed by two devices. Link endpoint
/// port numbers do not affect the grouping, and drawing does not modify topology.
#[derive(Clone, Copy, Debug)]
pub(super) struct CableLane {
    rank: usize,
    count: usize,
}

impl CableLane {
    pub(super) fn parallel(self) -> bool {
        self.count > 1
    }

    pub(super) fn offset(self, scale: f64, minimum: f64) -> f64 {
        let spacing = (14.0 * scale).clamp(minimum, 28.0);
        (self.rank as f64 - (self.count as f64 - 1.0) * 0.5) * spacing
    }
}

pub(super) fn cable_lanes(project: &Project) -> std::collections::BTreeMap<LinkId, CableLane> {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<(NodeId, NodeId), Vec<LinkId>> = BTreeMap::new();
    for (id, link) in project.links() {
        let [a, b] = link.ends;
        let pair = (a.node.min(b.node), a.node.max(b.node));
        groups.entry(pair).or_default().push(id);
    }
    let mut lanes = BTreeMap::new();
    for mut ids in groups.into_values() {
        // Stable across redraw, save/open, and regardless of insertion in a map.
        ids.sort_unstable();
        let count = ids.len();
        for (rank, id) in ids.into_iter().enumerate() {
            lanes.insert(id, CableLane { rank, count });
        }
    }
    lanes
}

/// Shared f64 polyline math for interactive rendering and SVG world geometry.
/// The outer two bends fan from each device; the central legs are parallel.
/// Screen rendering keeps a minimum lane spacing so even zoomed-out links are
/// independently selectable. Static export uses scale=1 and the same geometry.
pub(super) fn cable_vertices(
    a: [f64; 2],
    b: [f64; 2],
    lane: CableLane,
    scale: f64,
    minimum: f64,
) -> [[f64; 2]; 4] {
    let delta = [b[0] - a[0], b[1] - a[1]];
    let span = delta[0].hypot(delta[1]);
    let offset = lane.offset(scale, minimum);
    if span <= 1.0e-7 {
        // Devices may occupy the same coordinates temporarily. Keep links
        // finite, visible outside the overlapped icons, and individually hittable.
        let side = if offset < 0.0 { -1.0 } else { 1.0 };
        let radius = (42.0 * scale).max(18.0) + offset.abs();
        return [
            a,
            [a[0] + side * radius, a[1] - radius],
            [a[0] + side * radius, a[1] + radius],
            b,
        ];
    }
    if !lane.parallel() {
        return [a, a, b, b];
    }
    let unit = [delta[0] / span, delta[1] / span];
    let normal = [-unit[1], unit[0]];
    let bend = (span * 0.25).min((38.0 * scale).max(8.0));
    [
        a,
        [
            a[0] + unit[0] * bend + normal[0] * offset,
            a[1] + unit[1] * bend + normal[1] * offset,
        ],
        [
            b[0] - unit[0] * bend + normal[0] * offset,
            b[1] - unit[1] * bend + normal[1] * offset,
        ],
        b,
    ]
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CablePath {
    points: [Pos2; 4],
    side: f32,
}

impl CablePath {
    pub(super) fn new(a: Pos2, b: Pos2, lane: CableLane, scale: f32) -> Self {
        Self::with_spacing(a, b, lane, scale, 14.0)
    }

    pub(super) fn bent(a: Pos2, b: Pos2, bend: Option<Pos2>, lane: CableLane, scale: f32) -> Self {
        match bend {
            Some(p) => Self {
                points: [a, p, p, b],
                side: lane.offset(f64::from(scale), 14.0) as f32,
            },
            None => Self::new(a, b, lane, scale),
        }
    }

    pub(super) fn presentation(a: Pos2, b: Pos2, lane: CableLane, scale: f32) -> Self {
        // The overview is not interactive, so its fine wires can be more compact.
        Self::with_spacing(a, b, lane, scale, 2.5)
    }

    fn with_spacing(a: Pos2, b: Pos2, lane: CableLane, scale: f32, minimum: f64) -> Self {
        let vertices = cable_vertices(
            [f64::from(a.x), f64::from(a.y)],
            [f64::from(b.x), f64::from(b.y)],
            lane,
            f64::from(scale),
            minimum,
        );
        Self {
            points: vertices.map(|[x, y]| egui::pos2(x as f32, y as f32)),
            side: lane.offset(f64::from(scale), minimum) as f32,
        }
    }

    pub(super) fn segments(self) -> impl Iterator<Item = [Pos2; 2]> {
        [
            [self.points[0], self.points[1]],
            [self.points[1], self.points[2]],
            [self.points[2], self.points[3]],
        ]
        .into_iter()
        .filter(|[a, b]| a != b)
    }

    pub(super) fn length(self) -> f32 {
        self.segments().map(|[a, b]| a.distance(b)).sum()
    }

    pub(super) fn distance(self, pointer: Pos2) -> f32 {
        self.segments()
            .map(|[a, b]| line_distance(pointer, a, b))
            .fold(f32::INFINITY, f32::min)
    }

    pub(super) fn at(self, distance: f32) -> Pos2 {
        let mut left = distance.max(0.0);
        for [a, b] in self.segments() {
            let length = a.distance(b);
            if left <= length {
                return a + (b - a) * (left / length);
            }
            left -= length;
        }
        self.points[3]
    }

    /// At small zooms the cable might be shorter than its port names. Spread
    /// the badges along the same endpoint ordering so they cannot cover each
    /// other; thin leaders still connect every badge to its own side.
    pub(super) fn endpoint_badges(self, along: f32, sizes: [egui::Vec2; 2]) -> [(Pos2, Pos2); 2] {
        let a = self.at(along);
        let b = self.at(self.length() - along);
        let chord = b - a;
        let distance = chord.length();
        let direction = if distance > 0.01 {
            chord / distance
        } else {
            self.label_direction()
        };
        let space = (sizes[0] + sizes[1]) * 0.5 + vec2(4.0, 4.0);
        let minimum =
            (space.x / direction.x.abs().max(1.0e-5)).min(space.y / direction.y.abs().max(1.0e-5));
        let spread = ((minimum - distance) * 0.5).max(0.0);
        let normal = self.label_normal() * 15.0;
        [
            (a, a + normal - direction * spread),
            (b, b + normal + direction * spread),
        ]
    }

    fn label_direction(self) -> egui::Vec2 {
        [
            self.points[2] - self.points[1],
            self.points[3] - self.points[0],
            self.points[1] - self.points[0],
        ]
        .into_iter()
        .find(|delta| delta.length_sq() > 0.0001)
        .map_or(vec2(1.0, 0.0), |delta| delta.normalized())
    }

    pub(super) fn label_normal(self) -> egui::Vec2 {
        let direction = self.label_direction();
        let normal = vec2(-direction.y, direction.x);
        if self.side < 0.0 || (self.side == 0.0 && normal.y > 0.0) {
            -normal
        } else {
            normal
        }
    }
}

pub(super) fn hovered_cable(
    paths: &std::collections::BTreeMap<LinkId, CablePath>,
    pointer: Pos2,
) -> Option<LinkId> {
    paths
        .iter()
        .filter_map(|(&id, path)| {
            let distance = path.distance(pointer);
            (distance <= 7.0).then_some((id, distance))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(id, _)| id)
}

/// Live association overlays, independent of stored cable IDs and link tools.
/// A disconnected or powered-off client disappears immediately; only the
/// authenticated runtime relationship is drawn, never a guessed SSID link.
pub(super) fn radio_links(
    project: &Project,
    wireless: &netlab_packet_core::wireless::Associations,
) -> Vec<(NodeId, NodeId)> {
    project
        .nodes()
        .filter_map(|(client, _)| {
            project.wireless_client_available(client).then_some(())?;
            wireless
                .access_point(project, client)
                .map(|ap| (client, ap))
        })
        .collect()
}

/// Dash only the potentially visible interval, not the entire world-sized link.
pub(super) fn dashed_cable(p: &Painter, clip: Rect, a: Pos2, b: Pos2, stroke: Stroke) {
    let edge = b - a;
    let len = edge.length();
    if len <= f32::EPSILON {
        return;
    }
    let dir = edge / len;
    let projected = [
        clip.left_top(),
        clip.right_top(),
        clip.left_bottom(),
        clip.right_bottom(),
    ]
    .map(|point| (point - a).dot(dir));
    let min = projected
        .into_iter()
        .fold(f32::INFINITY, f32::min)
        .clamp(0.0, len);
    let max = projected
        .into_iter()
        .fold(f32::NEG_INFINITY, f32::max)
        .clamp(0.0, len);
    let first = (min / 10.0).floor() as usize;
    let last = (max / 10.0).ceil() as usize;
    for i in first..last {
        let start = i as f32 * 10.0;
        p.line_segment([a + dir * start, a + dir * (start + 6.0).min(len)], stroke);
    }
}

pub(super) const CANVAS_TILE: egui::Vec2 = vec2(122.0, 70.0);

pub(super) fn node_hit_rect(card: Rect, scale: f32) -> Rect {
    Rect::from_center_size(card.center(), vec2(100.0, 70.0) * scale)
}

pub(super) fn line_distance(pointer: Pos2, a: Pos2, b: Pos2) -> f32 {
    let edge = b - a;
    let length = edge.length_sq();
    if length <= f32::EPSILON {
        return pointer.distance(a);
    }
    let t = ((pointer - a).dot(edge) / length).clamp(0.0, 1.0);
    pointer.distance(a + edge * t)
}

pub(super) fn endpoint_label_extent(p: &Painter, text: &str, foreground: Color32) -> egui::Vec2 {
    p.layout_no_wrap(text.into(), FontId::monospace(10.5), foreground)
        .size()
        + vec2(10.0, 5.0)
}

pub(super) fn endpoint_label(
    p: &Painter,
    pos: Pos2,
    text: &str,
    foreground: Color32,
    fill: Color32,
) {
    let galley = p.layout_no_wrap(text.into(), FontId::monospace(10.5), foreground);
    let badge = Rect::from_center_size(pos, galley.size() + vec2(10.0, 5.0));
    p.rect_filled(badge, 3, fill);
    p.galley(badge.center() - galley.size() * 0.5, galley, foreground);
}

pub(super) fn link_caption(project: &Project, endpoint: Endpoint) -> String {
    project
        .node(endpoint.node)
        .and_then(|node| {
            let port = node.port(endpoint.port)?;
            Some(if node.model == Some(EquipmentModel::IpPhone) {
                port.name
            } else {
                port.short.unwrap_or(port.name)
            })
        })
        .unwrap_or("?")
        .into()
}

pub(super) fn node_icon_rect(card: Rect, scale: f32) -> Rect {
    Rect::from_center_size(
        card.center() - vec2(0.0, 9.0 * scale),
        vec2(64.0, 42.0) * scale,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parallel_switches() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let a = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let b = ws.selected.unwrap();
        assert!(ws.change(Change::Move {
            node: a,
            position: crate::Position { x: 30, y: 160 }
        }));
        assert!(ws.change(Change::Move {
            node: b,
            position: crate::Position { x: 340, y: 160 }
        }));
        for port in 0..3 {
            let left = Endpoint { node: a, port };
            let right = Endpoint {
                node: b,
                port: port + 3,
            };
            // The user's chosen connection order is immaterial.
            let (first, second) = if port % 2 == 0 {
                (left, right)
            } else {
                (right, left)
            };
            assert!(ws.change(Change::Connect {
                a: first,
                b: second,
                cable: Some(Medium::Copper)
            }));
        }
        (ws, a, b)
    }

    #[test]
    fn actual_canvas_shift_and_marquee_move_devices_as_one_undo() {
        let (ws, a, b) = parallel_switches();
        let ctx = egui::Context::default();
        let mut app = crate::Desktop::new(&ctx, "test".into());
        app.workspace = ws;
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0));
        let run = |app: &mut crate::Desktop, events| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| app.canvas(ctx),
            );
        };
        let pointer = |pos, pressed, shift| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: if shift {
                egui::Modifiers::SHIFT
            } else {
                egui::Modifiers::NONE
            },
        };
        let click = |app: &mut crate::Desktop, pos, shift| {
            run(app, vec![egui::Event::PointerMoved(pos)]);
            run(app, vec![pointer(pos, true, shift)]);
            run(app, vec![pointer(pos, false, false)]);
        };
        run(&mut app, vec![]);
        let screen_for = |app: &crate::Desktop, id| {
            let p = app.workspace.topology.node(id).unwrap().position;
            let top = app
                .camera
                .screen_at(app.camera.viewport.unwrap(), vec2(p.x as f32, p.y as f32));
            node_hit_rect(
                Rect::from_min_size(top, CANVAS_TILE * app.camera.zoom),
                app.camera.zoom,
            )
            .center()
        };
        let ap = screen_for(&app, a);
        click(&mut app, ap, false);
        let bp = screen_for(&app, b);
        click(&mut app, bp, true);
        assert_eq!(
            app.diagram.selected.iter().copied().collect::<Vec<_>>(),
            [a, b]
        );
        let before = app.workspace.topology.clone();
        let history = app.workspace.undo.len();
        let revision = app.workspace.revision;
        let ap = screen_for(&app, a);
        let target = ap + vec2(40.0, 30.0);
        run(&mut app, vec![egui::Event::PointerMoved(ap)]);
        run(&mut app, vec![pointer(ap, true, false)]);
        run(&mut app, vec![egui::Event::PointerMoved(target)]);
        run(&mut app, vec![pointer(target, false, false)]);
        let delta = |id| {
            let old = before.node(id).unwrap().position;
            let new = app.workspace.topology.node(id).unwrap().position;
            (new.x - old.x, new.y - old.y)
        };
        assert_eq!(delta(a), delta(b));
        assert_ne!(delta(a), (0, 0));
        assert_eq!(app.workspace.undo.len(), history + 1);
        assert_eq!(app.workspace.revision, revision);
        app.history(false);
        assert_eq!(app.workspace.topology, before);
        run(&mut app, vec![]);
        let ap = screen_for(&app, a);
        let bp = screen_for(&app, b);
        let start = egui::pos2(ap.x.min(bp.x) - 50.0, ap.y.min(bp.y) - 60.0);
        let end = egui::pos2(ap.x.max(bp.x) + 50.0, ap.y.max(bp.y) + 60.0);
        run(&mut app, vec![egui::Event::PointerMoved(start)]);
        run(&mut app, vec![pointer(start, true, false)]);
        run(&mut app, vec![egui::Event::PointerMoved(end)]);
        run(&mut app, vec![pointer(end, false, false)]);
        assert_eq!(
            app.diagram.selected.iter().copied().collect::<Vec<_>>(),
            [a, b]
        );
    }

    #[test]
    fn actual_advanced_canvas_bend_handle_moves_only_on_drag() {
        let (ws, a, b) = parallel_switches();
        let ctx = egui::Context::default();
        let mut app = crate::Desktop::new(&ctx, "test".into());
        app.workspace = ws;
        app.workspace_view.advanced_for_test();
        app.workspace.selected = None;
        let link = app.workspace.topology.links().next().unwrap().0;
        app.selected_cable = Some(link);
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0));
        let run = |app: &mut crate::Desktop, events| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| app.canvas(ctx),
            );
        };
        let pointer = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(&mut app, vec![]);
        let viewport = app.camera.viewport.unwrap();
        let zoom = app.camera.zoom;
        let endpoint = |id| {
            let p = app.workspace.topology.node(id).unwrap().position;
            app.camera.screen_at(viewport, vec2(p.x as f32, p.y as f32)) + CANVAS_TILE * zoom * 0.5
                - vec2(0.0, 9.0 * zoom)
        };
        let path = CablePath::new(
            endpoint(a),
            endpoint(b),
            cable_lanes(&app.workspace.topology)[&link],
            zoom,
        );
        let mid = path.at(path.length() * 0.5);
        let target = mid + vec2(0.0, 85.0);
        let before = app.workspace.topology.clone();
        let history = app.workspace.undo.len();
        let revision = app.workspace.revision;
        run(&mut app, vec![egui::Event::PointerMoved(mid)]);
        run(&mut app, vec![pointer(mid, true)]);
        run(&mut app, vec![pointer(mid, false)]);
        assert_eq!(
            app.workspace.topology, before,
            "click alone must not create persistent bend"
        );
        run(&mut app, vec![pointer(mid, true)]);
        run(&mut app, vec![egui::Event::PointerMoved(target)]);
        run(&mut app, vec![pointer(target, false)]);
        let world = app.camera.world_at(viewport, target);
        assert_eq!(
            app.workspace.topology.cable_bend(link),
            Some(crate::Position {
                x: world.x.round() as i32,
                y: world.y.round() as i32
            })
        );
        assert_eq!(app.workspace.undo.len(), history + 1);
        assert_eq!(app.workspace.revision, revision);
        app.history(false);
        assert_eq!(app.workspace.topology, before);
    }

    #[test]
    fn canvas_notes_bends_roundtrip_without_network_revision_and_warn_on_pkt() {
        use std::io::Cursor;
        let (mut ws, _, _) = parallel_switches();
        let before = ws.topology.clone();
        let revision = ws.revision;
        let link = ws.topology.links().next().unwrap().0;
        let bend = crate::Position { x: -180, y: 290 };
        assert!(ws.change(Change::AddNote {
            position: crate::Position { x: 35, y: -70 },
            text: "LAN <test>\nИван".into()
        }));
        assert!(ws.change(Change::SetCableBend {
            link,
            bend: Some(bend)
        }));
        assert_eq!(ws.revision, revision);
        assert!(ws.topology.same_network_configuration(&before));
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let opened = netlab_project_format::read_from(Cursor::new(bytes.into_inner()))
            .unwrap()
            .project;
        assert_eq!(opened, ws.topology);
        assert_eq!(opened.cable_bend(link), Some(bend));
        assert_eq!(opened.notes().next().unwrap().1.text, "LAN <test>\nИван");
        let preview = netlab_project_format::packet_tracer::export_plan(&opened).unwrap();
        let warnings = preview["warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("text annotations"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap_or("").contains("manual cable bends"))
        );
        assert!(ws.history(false));
        assert_eq!(ws.topology.cable_bend(link), None);
        assert!(ws.history(false));
        assert_eq!(ws.topology.notes().count(), 0);
    }

    #[test]
    fn mismatched_router_end_health_and_bent_hit_test_are_independent() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let router = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        let a = Endpoint {
            node: router,
            port: 0,
        };
        let b = Endpoint {
            node: switch,
            port: 0,
        };
        assert!(ws.change(Change::Connect {
            a,
            b,
            cable: Some(Medium::Copper)
        }));
        ws.topology.set_running_port(a, true).unwrap();
        let (id, link) = ws.topology.links().next().unwrap();
        let link = *link;
        assert!(!endpoint_health(&ws.topology, &link, a));
        assert!(endpoint_health(&ws.topology, &link, b));
        ws.topology
            .set_running_interface_ipv4(
                a,
                Some(netlab_topology::HostIpv4::new("10.0.0.1".parse().unwrap(), 8).unwrap()),
            )
            .unwrap();
        assert!(endpoint_health(&ws.topology, &link, a));
        let path = CablePath::bent(
            Pos2::ZERO,
            egui::pos2(200.0, 0.0),
            Some(egui::pos2(100.0, 100.0)),
            cable_lanes(&ws.topology)[&id],
            1.0,
        );
        assert!(path.distance(egui::pos2(100.0, 100.0)) < 0.01);
        assert!(path.distance(egui::pos2(100.0, 0.0)) > 40.0);
        assert_ne!(mix_color(ACTIVE_COLOR, INACTIVE_COLOR, 0.5), ACTIVE_COLOR);
    }

    #[test]
    fn parallel_cables_have_independent_hits_and_nonoverlapping_end_badges_at_all_zooms() {
        let (ws, _, _) = parallel_switches();
        let before = ws.topology.clone();
        let lanes = cable_lanes(&ws.topology);
        assert_eq!(lanes.len(), 3);
        assert_eq!(
            lanes
                .values()
                .map(|lane| lane.offset(1.0, 14.0))
                .collect::<Vec<_>>(),
            [-14.0, 0.0, 14.0]
        );
        let a = egui::pos2(300.0, 300.0);
        for scale in [0.12, 0.5, 1.0, 2.0, 4.0] {
            for dir in [
                vec2(1.0, 0.0),
                vec2(-1.0, 0.0),
                vec2(0.0, 1.0),
                vec2(0.0, -1.0),
                vec2(0.8, -0.6),
                vec2(-0.6, 0.8),
                egui::Vec2::ZERO,
            ] {
                let b = a + dir * (142.0 * scale);
                let paths: std::collections::BTreeMap<_, _> = lanes
                    .iter()
                    .map(|(&id, &lane)| (id, CablePath::new(a, b, lane, scale)))
                    .collect();
                for (&id, &path) in &paths {
                    let length = path.length();
                    assert!(length > 0.0 && length.is_finite());
                    assert!(path.at(0.0).distance(a) < 0.02);
                    assert!(path.at(length).distance(b) < 0.02);
                    let middle = path.at(length * 0.5);
                    assert_eq!(hovered_cable(&paths, middle), Some(id), "{scale}, {dir:?}");
                    let sizes = [vec2(52.0, 18.0), vec2(72.0, 18.0)];
                    let [(anchor_a, badge_a), (anchor_b, badge_b)] =
                        path.endpoint_badges(length * 0.34, sizes);
                    assert!(path.distance(anchor_a) < 0.02 && path.distance(anchor_b) < 0.02);
                    assert!(
                        !Rect::from_center_size(badge_a, sizes[0])
                            .intersects(Rect::from_center_size(badge_b, sizes[1]))
                    );
                }
            }
        }
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn actual_canvas_selects_each_parallel_link_and_draws_its_port_names() {
        let (ws, a, b) = parallel_switches();
        let original = ws.topology.clone();
        let ctx = egui::Context::default();
        let mut app = crate::Desktop::new(&ctx, "test".into());
        app.workspace = ws;
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0));
        let run = |app: &mut crate::Desktop, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| app.canvas(ctx),
            )
        };
        let _ = run(&mut app, vec![]);
        let world_point =
            |p: crate::Position| vec2(p.x as f32, p.y as f32) + CANVAS_TILE * 0.5 - vec2(0.0, 9.0);
        let a_world = world_point(app.workspace.topology.node(a).unwrap().position);
        let b_world = world_point(app.workspace.topology.node(b).unwrap().position);
        for scale in [0.12, 1.0, 4.0] {
            app.camera.zoom = scale;
            let viewport = app.camera.viewport.unwrap();
            app.camera.center_on(viewport, (a_world + b_world) * 0.5);
            let _ = run(&mut app, vec![]);
            let viewport = app.camera.viewport.unwrap();
            let start = app.camera.screen_at(viewport, a_world);
            let end = app.camera.screen_at(viewport, b_world);
            for (id, lane) in cable_lanes(&app.workspace.topology) {
                let path = CablePath::new(start, end, lane, scale);
                let cursor = path.at(path.length() * 0.5);
                assert!(viewport.contains(cursor));
                let output = run(&mut app, vec![egui::Event::PointerMoved(cursor)]);
                let link = app
                    .workspace
                    .topology
                    .links()
                    .find(|(other, _)| *other == id)
                    .unwrap()
                    .1;
                for endpoint in link.ends {
                    let name = link_caption(&app.workspace.topology, endpoint);
                    assert!(
                        output.shapes.iter().any(|clipped| matches!(&clipped.shape,
                        egui::Shape::Text(text) if text.galley.text()==name)),
                        "hovered port {name} at zoom {scale}, link {id:?}, cursor {cursor:?}, selected {:?}, layer {:?}, text {:?}",
                        app.selected_cable,
                        ctx.layer_id_at(cursor),
                        output
                            .shapes
                            .iter()
                            .filter_map(|clipped| if let egui::Shape::Text(text) = &clipped.shape {
                                Some(text.galley.text())
                            } else {
                                None
                            })
                            .collect::<Vec<_>>()
                    );
                }
                let click = |pressed| egui::Event::PointerButton {
                    pos: cursor,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let _ = run(&mut app, vec![click(true)]);
                let _ = run(&mut app, vec![click(false)]);
                assert_eq!(
                    app.selected_cable,
                    Some(id),
                    "clicked lane {id:?} at zoom {scale}"
                );
            }
        }
        assert_eq!(app.workspace.topology, original);
    }

    #[test]
    fn camera_tracks_raw_trackpad_and_mouse_events_without_topology_mutation() {
        use egui::{Event, Modifiers, MouseWheelUnit, PointerButton};
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let before = ws.topology.clone();
        let undo = ws.undo.len();
        let rect = Rect::from_min_size(egui::pos2(200.0, 100.0), vec2(500.0, 400.0));
        let cursor = rect.center();
        let mut camera = Camera::default();
        let accepts = |p| rect.contains(p);

        // macOS two-finger gestures give Point deltas: content follows fingers,
        // including negative coordinates, without requiring a button.
        assert!(camera.process_event(
            rect,
            &Event::MouseWheel {
                unit: MouseWheelUnit::Point,
                delta: vec2(120.0, -45.0),
                modifiers: Modifiers::NONE
            },
            Some(cursor),
            accepts,
            false
        ));
        assert_eq!(
            camera.screen_at(rect, egui::Vec2::ZERO),
            rect.min + vec2(120.0, -45.0)
        );
        assert_eq!(camera.zoom, 1.0);

        // Discrete physical wheel zooms around the exact world point under mouse.
        let anchored = camera.world_at(rect, cursor);
        assert!(camera.process_event(
            rect,
            &Event::MouseWheel {
                unit: MouseWheelUnit::Line,
                delta: vec2(0.0, 1.0),
                modifiers: Modifiers::NONE
            },
            Some(cursor),
            accepts,
            false
        ));
        assert!(camera.zoom > 1.0);
        assert!((camera.screen_at(rect, anchored) - cursor).length() < 0.01);
        let old_zoom = camera.zoom;
        assert!(camera.process_event(rect, &Event::Zoom(0.75), Some(cursor), accepts, false));
        assert!((camera.zoom - old_zoom * 0.75).abs() < 0.001);
        assert!((camera.screen_at(rect, anchored) - cursor).length() < 0.01);

        let origin = camera.origin(rect);
        let press = Event::PointerButton {
            pos: cursor,
            button: PointerButton::Middle,
            pressed: true,
            modifiers: Modifiers::NONE,
        };
        assert!(camera.process_event(rect, &press, Some(cursor), accepts, false));
        let outside = cursor - vec2(23000.0, 28000.0);
        assert!(camera.process_event(
            rect,
            &Event::PointerMoved(outside),
            Some(outside),
            accepts,
            false
        ));
        let release = Event::PointerButton {
            pos: outside,
            button: PointerButton::Middle,
            pressed: false,
            modifiers: Modifiers::NONE,
        };
        assert!(camera.process_event(rect, &release, Some(outside), accepts, false));
        assert!(camera.drag.is_none());
        assert!((camera.origin(rect) - origin - (outside - cursor)).length() < 0.1);
        assert!(!camera.process_event(rect, &Event::Zoom(1.5), Some(outside), accepts, false));
        assert_eq!(ws.topology, before);
        assert_eq!(ws.undo.len(), undo);
    }

    #[test]
    fn camera_places_devices_in_visible_signed_world_after_pan_and_fits() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let rect = Rect::from_min_size(egui::pos2(150.0, 80.0), vec2(640.0, 480.0));
        let mut camera = Camera {
            viewport: Some(rect),
            ..Default::default()
        };
        assert_eq!(camera.placement(&ws.topology), None);
        camera.center_on(rect, vec2(-6000.0, 25000.0));
        let p = camera.placement(&ws.topology).unwrap();
        assert!(p.x < 0 && p.y > 24000);
        let tile = Rect::from_min_size(egui::pos2(p.x as f32, p.y as f32), CANVAS_TILE);
        assert!(camera.visible_world(rect).contains_rect(tile));
        let range = Rect::from_min_max(egui::pos2(-500.0, -200.0), egui::pos2(700.0, 1000.0));
        camera.fit(rect, range);
        assert!(camera.visible_world(rect).contains_rect(range));
    }

    #[test]
    fn cable_selection_filters_and_commits_once() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        assert!(ws.add(Kind::Switch));
        assert!(ws.add(Kind::Router));
        let ids: Vec<_> = ws.topology.nodes().map(|(id, _)| id).collect();
        let a = Endpoint {
            node: ids[0],
            port: 0,
        };
        let b = Endpoint {
            node: ids[1],
            port: 1,
        };
        assert_eq!(
            available_ports(&ws.topology, ids[0], Cable::Straight, None).len(),
            1
        );
        assert!(available_ports(&ws.topology, ids[0], Cable::Fiber, None).is_empty());
        assert!(available_ports(&ws.topology, ids[0], Cable::Auto, Some(a)).is_empty());
        let before = ws.topology.clone();
        let history = ws.undo.len();
        let mut tool = CableTool::default();
        tool.choose(Cable::Crossover);
        tool.open_picker(ids[0], Pos2::ZERO, false);
        assert!(tool.select_port(&mut ws, a, false).is_none());
        assert_eq!(tool.source, Some(a));
        assert!(!tool.picking());
        tool.open_picker(ids[1], Pos2::ZERO, false);
        tool.cancel();
        assert!(!tool.active());
        assert_eq!(ws.topology, before);
        tool.choose(Cable::Crossover);
        tool.open_picker(ids[0], Pos2::ZERO, false);
        assert!(tool.select_port(&mut ws, a, false).is_none());
        tool.open_picker(ids[1], Pos2::ZERO, false);
        assert!(tool.select_port(&mut ws, a, false).is_none());
        assert!(tool.failed);
        let id = tool.select_port(&mut ws, b, false).unwrap();
        assert!(!tool.active());
        assert_eq!(ws.undo.len(), history + 1);
        let link = ws
            .topology
            .links()
            .find(|(link_id, _)| *link_id == id)
            .unwrap()
            .1;
        assert_eq!(link.copper_wiring, CopperWiring::Crossover);
        assert!(available_ports(&ws.topology, ids[0], Cable::Straight, None).is_empty());
        let snapshot = ws.topology.clone();
        assert!(connect(&mut ws, Cable::Fiber, a, b).is_none());
        assert_eq!(ws.topology, snapshot);
        assert!(ws.history(false));
        assert_eq!(ws.topology.links().count(), 0);
        assert!(ws.history(true));
        assert_eq!(ws.topology.links().count(), 1);
    }
    #[test]
    fn actual_canvas_clicks_place_and_auto_connect_without_opening_a_picker() {
        let ctx = egui::Context::default();
        let mut app = crate::Desktop::new(&ctx, "test".into());
        let screen = Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0));
        let run = |app: &mut crate::Desktop, events, modifiers| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| app.canvas(ctx),
            );
        };
        let click = |app: &mut crate::Desktop, pos, modifiers| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers,
            };
            run(app, vec![egui::Event::PointerMoved(pos)], modifiers);
            run(app, vec![button(true)], modifiers);
            run(app, vec![button(false)], modifiers);
        };
        let click_event_shift = |app: &mut crate::Desktop, pos, on_press: bool| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: if pressed == on_press {
                    egui::Modifiers::SHIFT
                } else {
                    egui::Modifiers::NONE
                },
            };
            run(
                app,
                vec![egui::Event::PointerMoved(pos)],
                egui::Modifiers::NONE,
            );
            run(app, vec![button(true)], egui::Modifiers::NONE);
            run(app, vec![button(false)], egui::Modifiers::NONE);
        };
        assert!(app.add_catalog_equipment(Kind::Pc, None, None));
        assert_eq!(app.workspace.topology.nodes().count(), 0);
        run(&mut app, vec![], egui::Modifiers::NONE);
        let viewport = app.camera.viewport.unwrap();
        let a = viewport.center() - vec2(190.0, 70.0);
        let b = viewport.center() + vec2(180.0, -70.0);
        let expected = Placement::position(app.camera, viewport, a);
        click_event_shift(&mut app, a, true);
        assert!(app.placement_tool.is_some());
        assert_eq!(
            app.workspace.topology.nodes().next().unwrap().1.position,
            expected
        );
        click(&mut app, b, egui::Modifiers::NONE);
        assert!(app.placement_tool.is_none());
        assert_eq!(app.workspace.topology.nodes().count(), 2);
        assert!(app.add_catalog_equipment(Kind::Switch, None, None));
        click(
            &mut app,
            viewport.center() + vec2(0.0, 110.0),
            egui::Modifiers::NONE,
        );
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        let positions: Vec<_> = app
            .workspace
            .topology
            .nodes()
            .map(|(id, node)| {
                let top_left = app.camera.screen_at(
                    app.camera.viewport.unwrap(),
                    vec2(node.position.x as f32, node.position.y as f32),
                );
                let hit = node_icon_rect(
                    Rect::from_min_size(top_left, CANVAS_TILE * app.camera.zoom),
                    app.camera.zoom,
                )
                .center();
                (id, hit)
            })
            .collect();
        app.cable_tool.choose(Cable::Auto);
        click(&mut app, positions[2].1, egui::Modifiers::NONE);
        assert_eq!(app.cable_tool.source_node(), Some(positions[2].0));
        assert!(!app.cable_tool.picking());
        click_event_shift(&mut app, positions[0].1, false);
        assert_eq!(app.workspace.topology.links().count(), 1);
        assert_eq!(app.cable_tool.cable, Some(Cable::Auto));
        assert!(!app.cable_tool.picking());
        click(&mut app, positions[2].1, egui::Modifiers::NONE);
        click(&mut app, positions[1].1, egui::Modifiers::NONE);
        assert_eq!(app.workspace.topology.links().count(), 2);
        assert!(!app.cable_tool.active());
    }

    #[test]
    fn selected_placement_uses_world_position_and_shift_repeats() {
        let mut ws = Workspace::new();
        let tool = Placement {
            kind: Kind::Pc,
            model: None,
            layout: None,
        };
        let mut active = Some(tool);
        let a = crate::Position { x: -180, y: 80 };
        let b = crate::Position { x: 200, y: -70 };
        assert!(tool.place(&mut ws, a, true, &mut active));
        assert_eq!(active, Some(tool));
        assert!(tool.place(&mut ws, b, false, &mut active));
        assert_eq!(active, None);
        let positions: Vec<_> = ws.topology.nodes().map(|(_, node)| node.position).collect();
        assert_eq!(positions, [a, b]);
    }

    #[test]
    fn auto_connects_without_port_picker_and_manual_cables_keep_explicit_choice() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let pc1 = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let pc2 = ws.selected.unwrap();
        let mut tool = CableTool::default();
        tool.choose(Cable::Auto);
        tool.open_picker(switch, Pos2::ZERO, false);
        assert!(tool.select_auto(&mut ws, switch, true).is_none());
        assert_eq!(tool.source_node(), Some(switch));
        assert!(!tool.picking());
        assert!(tool.select_auto(&mut ws, switch, true).is_none());
        assert!(tool.failed);
        assert_eq!(ws.topology.links().count(), 0);
        let first = tool.select_auto(&mut ws, pc1, true).unwrap();
        assert_eq!(tool.cable, Some(Cable::Auto));
        assert_eq!(tool.source_node(), None);
        assert!(!tool.picking());
        let first_link = ws.topology.links().find(|(id, _)| *id == first).unwrap().1;
        assert_eq!(first_link.medium, Medium::Copper);
        let first_switch = first_link
            .ends
            .iter()
            .find(|e| e.node == switch)
            .unwrap()
            .port;
        tool.select_auto(&mut ws, switch, false);
        let second = tool.select_auto(&mut ws, pc2, false).unwrap();
        assert!(!tool.active());
        let second_link = ws.topology.links().find(|(id, _)| *id == second).unwrap().1;
        let second_switch = second_link
            .ends
            .iter()
            .find(|e| e.node == switch)
            .unwrap()
            .port;
        assert_ne!(first_switch, second_switch);
        assert!(ws.add(Kind::Pc));
        let pc3 = ws.selected.unwrap();
        tool.choose(Cable::Straight);
        tool.open_picker(switch, Pos2::ZERO, false);
        assert!(tool.picking());
        let a = available_ports(&ws.topology, switch, Cable::Straight, None)[0].0;
        tool.select_port(&mut ws, a, false);
        tool.open_picker(pc3, Pos2::ZERO, true);
        assert!(tool.picking());
        let b = available_ports(&ws.topology, pc3, Cable::Straight, Some(a))[0].0;
        assert!(tool.select_port(&mut ws, b, false).is_some());
        assert_eq!(tool.cable, Some(Cable::Straight));
        assert_eq!(tool.source_node(), None);
        assert!(!tool.picking());
    }

    #[test]
    fn phone_picker_allows_switch_and_pc_connections_independently() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::IpPhone));
        let phone = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        let uplink = Endpoint {
            node: phone,
            port: 0,
        };
        let downstream = Endpoint {
            node: phone,
            port: 1,
        };
        let ports = available_ports(&ws.topology, phone, Cable::Straight, None);
        assert_eq!(
            ports.iter().map(|(_, p)| p.name).collect::<Vec<_>>(),
            ["Switch", "PC"]
        );
        assert!(
            connect(
                &mut ws,
                Cable::Straight,
                Endpoint {
                    node: switch,
                    port: 0
                },
                uplink
            )
            .is_some()
        );
        assert_eq!(
            available_ports(&ws.topology, phone, Cable::Straight, None)[0].0,
            downstream
        );
        assert!(
            connect(
                &mut ws,
                Cable::Straight,
                downstream,
                Endpoint { node: pc, port: 0 }
            )
            .is_some()
        );
        assert!(available_ports(&ws.topology, phone, Cable::Straight, None).is_empty());
        assert_eq!(link_caption(&ws.topology, uplink), "Switch");
        assert_eq!(link_caption(&ws.topology, downstream), "PC");
    }
    #[test]
    fn console_requires_computer_and_network_device() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        assert!(ws.add(Kind::Pc));
        assert!(ws.add(Kind::Router));
        let ids: Vec<_> = ws.topology.nodes().map(|(id, _)| id).collect();
        let a = Endpoint {
            node: ids[0],
            port: 1,
        };
        assert!(available_ports(&ws.topology, ids[1], Cable::Console, Some(a)).is_empty());
        let b = available_ports(&ws.topology, ids[2], Cable::Console, Some(a))[0].0;
        assert!(connect(&mut ws, Cable::Console, a, b).is_some());
    }
    #[test]
    fn hit_testing_uses_segment_not_bounding_box() {
        let a = egui::pos2(0.0, 0.0);
        let b = egui::pos2(100.0, 100.0);
        assert!(line_distance(egui::pos2(50.0, 50.0), a, b) < 0.01);
        assert!(line_distance(egui::pos2(10.0, 90.0), a, b) > 50.0);
    }
}
