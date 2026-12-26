//! Canvas-only keyboard editing. The operating-system clipboard receives only
//! a non-secret per-copy marker; the actual project fragment remains private.
use crate::{
    Applied, Change, Command, Desktop, NodeId, Position, Text, Workspace, canvas_ui, device_panels,
    egui,
};
use netlab_topology::SchematicClipboard;
use std::collections::BTreeSet;

struct Copied {
    fragment: SchematicClipboard,
    marker: String,
}

#[derive(Default)]
pub(super) struct Clipboard {
    copied: Option<Copied>,
    generation: u64,
    request: Option<(Position, f64)>,
    request_cancelled: bool,
    verified: Option<(Position, f64)>,
}

impl Clipboard {
    fn store(&mut self, fragment: SchematicClipboard, ctx: &egui::Context) {
        self.generation = self.generation.wrapping_add(1);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let marker = format!(
            "CardBoard NetLab schematic (private session {}:{timestamp}:{})",
            std::process::id(),
            self.generation
        );
        // Clipboard marker is not a serialization of the project and contains
        // no names, addresses, configuration, tokens, files, or credentials.
        ctx.copy_text(marker.clone());
        self.copied = Some(Copied { fragment, marker });
        self.request = None;
        self.request_cancelled = false;
        self.verified = None;
    }

    pub(super) fn cancel_pending_paste(&mut self) {
        self.request_cancelled = self.request.is_some();
        self.verified = None;
    }

    fn matches(&self, text: &str) -> bool {
        self.copied.as_ref().is_some_and(|c| c.marker == text)
    }

    #[cfg(test)]
    pub(super) fn marker(&self) -> Option<&str> {
        self.copied.as_ref().map(|c| c.marker.as_str())
    }
}

impl Workspace {
    fn paste_schematic(
        &mut self,
        clipboard: &SchematicClipboard,
        center: Position,
    ) -> Option<BTreeSet<NodeId>> {
        let mut candidate = self.topology.clone();
        let ids = candidate
            .paste_schematic(
                clipboard,
                center,
                (
                    canvas_ui::CANVAS_TILE.x as u16,
                    canvas_ui::CANVAS_TILE.y as u16,
                ),
            )
            .ok()?;
        let mut engine = self.engine.clone();
        let mut runtime = self.runtime.clone();
        let mut selected = BTreeSet::new();
        for id in ids.into_values() {
            let Ok(Applied::Device(device)) = engine.apply(Command::AddDevice) else {
                return None;
            };
            runtime.insert(id, device);
            selected.insert(id);
        }
        let previous = std::mem::replace(&mut self.topology, candidate);
        self.engine = engine;
        self.runtime = runtime;
        self.selected = selected.iter().next().copied();
        self.record_history(previous);
        Some(selected)
    }

    fn remove_schematic(&mut self, selected: &BTreeSet<NodeId>) -> bool {
        if selected.is_empty() {
            return false;
        }
        let mut candidate = self.topology.clone();
        let mut engine = self.engine.clone();
        let mut runtime = self.runtime.clone();
        for &id in selected {
            if candidate.apply(Change::Remove(id)).is_err() {
                return false;
            }
            let Some(device) = runtime.remove(&id) else {
                return false;
            };
            if engine.apply(Command::RemoveDevice(device)).is_err() {
                return false;
            }
        }
        let previous = std::mem::replace(&mut self.topology, candidate);
        self.engine = engine;
        self.runtime = runtime;
        self.selected = None;
        for &id in selected {
            self.syslog.clear(id);
            self.local_console.invalidate(id);
        }
        self.record_history(previous);
        true
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Action {
    Undo,
    Redo,
    Copy,
    Cut,
    Delete,
    RequestPaste,
    Paste,
}

fn key_action(key: egui::Key, m: egui::Modifiers) -> Option<Action> {
    use egui::Key;
    if m.alt {
        return None;
    }
    let control = m.ctrl || m.command || m.mac_cmd;
    if control {
        match (key, m.shift) {
            (Key::Z, false) => Some(Action::Undo),
            (Key::Z, true) | (Key::Y, false) => Some(Action::Redo),
            (Key::C, false) => Some(Action::Copy),
            (Key::X, false) => Some(Action::Cut),
            (Key::V, false) => Some(Action::RequestPaste),
            _ => None,
        }
    } else if !m.shift && matches!(key, Key::Backspace | Key::Delete) {
        Some(Action::Delete)
    } else {
        None
    }
}

impl Desktop {
    fn canvas_keyboard_blocked(&self, ctx: &egui::Context, layer: egui::LayerId) -> bool {
        self.pending_file.is_some()
            || self.file_compatibility.is_some()
            || self.packet_tracer_export.is_some()
            || self.native_pkt_export.is_some()
            || self.rename.is_some()
            || self.diagram.note_editor.is_some()
            || egui::Popup::is_any_open(ctx)
            || !ctx.memory(|m| m.is_above_modal_layer(layer))
            || device_panels::owns_keyboard(ctx, &self.device_windows)
            || ctx.memory(|m| m.focused()).is_some_and(|id| {
                // In particular, Ctrl+C in an emulated terminal remains an
                // interrupt and Cmd+V into an editor remains plain text paste.
                egui::TextEdit::load_state(ctx, id).is_some() || ctx.read_response(id).is_none()
            })
    }

    fn selected_schematic_devices(&self) -> BTreeSet<NodeId> {
        let mut selected: BTreeSet<_> = self
            .diagram
            .selected
            .iter()
            .copied()
            .filter(|&id| self.workspace.topology.node(id).is_some())
            .collect();
        if let Some(id) = self
            .workspace
            .selected
            .filter(|&id| self.workspace.topology.node(id).is_some())
        {
            selected.insert(id);
        }
        selected
    }

    fn clear_after_selection_edit(&mut self) {
        self.drag = None;
        self.diagram = Default::default();
        self.pending_port = None;
        self.cable_tool.cancel();
        self.placement_tool = None;
        self.selected_cable = None;
        self.rename = None;
        self.ipv4_edit = None;
        self.serial_result = None;
    }

    /// Handle the response to our own deferred RequestPaste before drawing
    /// any text editor. If keyboard focus changed while waiting, the canvas
    /// gate below drops the verified request; no OS text leaks into a field.
    pub(super) fn prepare_schematic_input(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        if self
            .clipboard
            .verified
            .is_some_and(|(_, expiry)| now > expiry)
        {
            self.clipboard.verified = None;
        }
        let Some((center, expiry)) = self.clipboard.request else {
            return;
        };
        if now > expiry {
            self.clipboard.request = None;
            return;
        }
        let mut received = false;
        let mut verified = false;
        ctx.input_mut(|input| {
            input.events.retain(|event| {
                if !received && let egui::Event::Paste(text) = event {
                    received = true;
                    verified = self.clipboard.matches(text);
                    false
                } else {
                    true
                }
            })
        });
        if received {
            self.clipboard.request = None;
            self.clipboard.verified =
                (verified && !self.clipboard.request_cancelled).then_some((center, expiry));
            self.clipboard.request_cancelled = false;
        }
    }

    /// The native backend emits Event::Copy/Cut/Paste for Cmd on Mac and
    /// Ctrl on Windows/Linux. Physical Ctrl+V on Mac is a Key event; ask egui
    /// to read the clipboard (never blindly paste our old fragment), then
    /// require the current per-copy marker in its subsequent Paste event.
    pub(super) fn schematic_shortcuts(
        &mut self,
        ctx: &egui::Context,
        layer: egui::LayerId,
        canvas: egui::Rect,
        clipped: egui::Rect,
    ) {
        let now = ctx.input(|i| i.time);
        let requested_center = self.clipboard.verified.take().map(|(center, _)| center);
        if self.canvas_keyboard_blocked(ctx, layer) {
            // Keep a cancelled request briefly only to consume its delayed
            // clipboard response before any text widget can see it.
            self.clipboard.cancel_pending_paste();
            return;
        }

        let tool_active = self.drag.is_some()
            || self.diagram.marquee.is_some()
            || self.diagram.note_drag.is_some()
            || self.diagram.bend_drag.is_some()
            || self.diagram.note_mode
            || self.cable_tool.active()
            || self.placement_tool.is_some();

        // Do not inspect or store external clipboard text. Only compare with
        // the marker if this session has a copied schematic.
        let mut actions = Vec::new();
        let saw_paste = ctx.input_mut(|input| {
            let mut saw_paste = false;
            input.events.retain(|event| {
                let action = match event {
                    egui::Event::Copy => Some(Action::Copy),
                    egui::Event::Cut => Some(Action::Cut),
                    egui::Event::Paste(text) => {
                        saw_paste = true;
                        self.clipboard.matches(text).then_some(Action::Paste)
                    }
                    egui::Event::Key {
                        key,
                        modifiers,
                        pressed: true,
                        repeat: false,
                        ..
                    } => key_action(*key, *modifiers),
                    _ => None,
                };
                if let Some(action) = action
                    && (!tool_active || matches!(action, Action::Undo | Action::Redo))
                {
                    if !actions.contains(&action) {
                        actions.push(action);
                    }
                    false
                } else {
                    true
                }
            });
            saw_paste
        });
        if requested_center.is_some() && !tool_active && !actions.contains(&Action::Paste) {
            actions.push(Action::Paste);
        }
        // A backend may synthesize both key and clipboard events. The native
        // Paste is authoritative, and a concurrent Copy/Cut changes the token
        // only after this event batch; never paste against the prior marker.
        if saw_paste
            || requested_center.is_some()
            || actions.contains(&Action::Copy)
            || actions.contains(&Action::Cut)
        {
            actions.retain(|action| *action != Action::RequestPaste);
        }
        if actions.contains(&Action::Copy) || actions.contains(&Action::Cut) {
            actions.retain(|action| *action != Action::Paste);
        }
        let cursor = ctx.input(|i| i.pointer.hover_pos()).and_then(|pointer| {
            if !clipped.contains(pointer)
                || !ctx
                    .layer_id_at(pointer)
                    .is_some_and(|hover| hover == layer || hover.order == egui::Order::Tooltip)
            {
                return None;
            }
            let world = self.camera.world_at(canvas, pointer);
            if !world.x.is_finite() || !world.y.is_finite() {
                return None;
            }
            // Avoid saturated values that could break relative geometry.
            let (x, y) = (f64::from(world.x).round(), f64::from(world.y).round());
            if x < f64::from(i32::MIN)
                || x > f64::from(i32::MAX)
                || y < f64::from(i32::MIN)
                || y > f64::from(i32::MAX)
            {
                return None;
            }
            Some(Position {
                x: x as i32,
                y: y as i32,
            })
        });

        for action in actions {
            match action {
                Action::Undo => self.history(false),
                Action::Redo => self.history(true),
                Action::Copy | Action::Cut => {
                    let selected = self.selected_schematic_devices();
                    if selected.is_empty() {
                        continue;
                    }
                    let Ok(fragment) = self.workspace.topology.copy_schematic(&selected) else {
                        self.notice = Some(Text::CanvasClipboardFailed);
                        continue;
                    };
                    if action == Action::Cut {
                        if !self.workspace.remove_schematic(&selected) {
                            self.notice = Some(Text::CanvasClipboardFailed);
                            continue;
                        }
                        self.clear_after_selection_edit();
                        self.device_windows.retain(|id| !selected.contains(id));
                    }
                    self.clipboard.store(fragment, ctx);
                    self.notice = Some(if action == Action::Cut {
                        Text::CanvasCut
                    } else {
                        Text::CanvasCopied
                    });
                }
                Action::Delete => {
                    let selected = self.selected_schematic_devices();
                    if !selected.is_empty() {
                        if self.workspace.remove_schematic(&selected) {
                            self.clear_after_selection_edit();
                            self.device_windows.retain(|id| !selected.contains(id));
                            self.notice = Some(Text::CanvasDeleted);
                        } else {
                            self.notice = Some(Text::CanvasClipboardFailed);
                        }
                    }
                }
                Action::RequestPaste => {
                    if self.clipboard.copied.is_some() {
                        if let Some(center) = cursor {
                            self.clipboard.request = Some((center, now + 1.0));
                            self.clipboard.request_cancelled = false;
                            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                        } else {
                            self.notice = Some(Text::CanvasPasteCursor);
                        }
                    }
                }
                Action::Paste => {
                    let Some(copied) = &self.clipboard.copied else {
                        continue;
                    };
                    let Some(center) = requested_center.or(cursor) else {
                        self.notice = Some(Text::CanvasPasteCursor);
                        continue;
                    };
                    if let Some(selected) = self.workspace.paste_schematic(&copied.fragment, center)
                    {
                        self.clear_after_selection_edit();
                        self.diagram.selected = selected;
                        self.notice = Some(Text::CanvasPasted);
                    } else {
                        self.notice = Some(Text::CanvasClipboardFailed);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Locale};
    use egui::{Event, Key, Modifiers, PointerButton, Pos2, Rect, vec2};
    use netlab_topology::{Endpoint, Medium};

    fn frame(app: &mut Desktop, ctx: &egui::Context, mut events: Vec<Event>) -> egui::FullOutput {
        // Each test key is a distinct press, not an OS autorepeat from a
        // previous held key. Include releases as a real keyboard does.
        let releases: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Key {
                    key,
                    physical_key,
                    modifiers,
                    pressed: true,
                    ..
                } => Some(Event::Key {
                    key: *key,
                    physical_key: *physical_key,
                    modifiers: *modifiers,
                    pressed: false,
                    repeat: false,
                }),
                _ => None,
            })
            .collect();
        events.extend(releases);
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0))),
                events,
                ..Default::default()
            },
            |ctx| app.canvas(ctx),
        )
    }

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn click(app: &mut Desktop, ctx: &egui::Context, pos: Pos2, modifiers: Modifiers) {
        frame(app, ctx, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            frame(
                app,
                ctx,
                vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers,
                }],
            );
        }
    }

    fn point(app: &Desktop, node: NodeId) -> Pos2 {
        let p = app.workspace.topology.node(node).unwrap().position;
        let viewport = app.camera.viewport_for_test();
        let top = app.camera.screen_at(viewport, vec2(p.x as f32, p.y as f32));
        canvas_ui::node_hit_rect(
            Rect::from_min_size(top, canvas_ui::CANVAS_TILE * app.camera.zoom),
            app.camera.zoom,
        )
        .center()
    }

    fn fixture(ctx: &egui::Context) -> (Desktop, NodeId, NodeId, NodeId) {
        let mut app = Desktop::new(ctx, "test".into());
        app.locale = Locale::En;
        assert!(app.workspace.add(Kind::Pc));
        let a = app.workspace.selected.unwrap();
        assert!(app.workspace.add(Kind::Switch));
        let b = app.workspace.selected.unwrap();
        assert!(app.workspace.add(Kind::Server));
        let external = app.workspace.selected.unwrap();
        assert!(app.workspace.change(Change::Connect {
            a: Endpoint { node: a, port: 0 },
            b: Endpoint { node: b, port: 0 },
            cable: Some(Medium::Copper)
        }));
        assert!(app.workspace.change(Change::Connect {
            a: Endpoint { node: b, port: 1 },
            b: Endpoint {
                node: external,
                port: 0
            },
            cable: Some(Medium::Copper)
        }));
        let bend = app
            .workspace
            .topology
            .link_at(Endpoint { node: a, port: 0 })
            .unwrap()
            .0;
        assert!(app.workspace.change(Change::SetCableBend {
            link: bend,
            bend: Some(Position { x: 120, y: -70 })
        }));
        app.camera.fit_next = true;
        frame(&mut app, ctx, vec![]);
        (app, a, b, external)
    }

    fn bbox_center(app: &Desktop, ids: &BTreeSet<NodeId>) -> Position {
        let mut points = Vec::new();
        for id in ids {
            let p = app.workspace.topology.node(*id).unwrap().position;
            points.push(p);
            points.push(Position {
                x: p.x + canvas_ui::CANVAS_TILE.x as i32,
                y: p.y + canvas_ui::CANVAS_TILE.y as i32,
            });
        }
        for (link, cable) in app.workspace.topology.links() {
            if cable.ends.iter().all(|e| ids.contains(&e.node))
                && let Some(p) = app.workspace.topology.cable_bend(link)
            {
                points.push(p);
            }
        }
        Position {
            x: (points.iter().map(|p| p.x).min().unwrap()
                + points.iter().map(|p| p.x).max().unwrap())
            .div_euclid(2),
            y: (points.iter().map(|p| p.y).min().unwrap()
                + points.iter().map(|p| p.y).max().unwrap())
            .div_euclid(2),
        }
    }

    #[test]
    fn actual_canvas_copy_paste_cut_undo_redo_and_delete_are_atomic() {
        let ctx = egui::Context::default();
        let (mut app, a, b, external) = fixture(&ctx);
        let a_point = point(&app, a);
        click(&mut app, &ctx, a_point, Modifiers::NONE);
        let b_point = point(&app, b);
        click(&mut app, &ctx, b_point, Modifiers::SHIFT);
        assert_eq!(app.diagram.selected, BTreeSet::from([a, b]));
        let original = app.workspace.topology.clone();
        let original_history = app.workspace.undo.len();
        let original_revision = app.workspace.revision;

        // Native winit emits Copy rather than a physical C key on both Mac
        // Command and Windows/Linux Ctrl. Only the marker reaches the OS.
        let output = frame(&mut app, &ctx, vec![Event::Copy]);
        let marker = app.clipboard.marker().unwrap().to_owned();
        assert!(output.platform_output.commands.iter().any(
            |command| matches!(command, egui::OutputCommand::CopyText(text) if text == &marker)
        ));
        assert!(!marker.contains(&original.node(a).unwrap().name));
        assert_eq!(app.workspace.topology, original);
        assert_eq!(app.workspace.undo.len(), original_history);
        frame(&mut app, &ctx, vec![Event::Paste("external text".into())]);
        assert_eq!(app.workspace.topology, original);

        // Zoom and pan through the real camera: the new scheme's extent
        // including its bent cable, not the top-left corner, meets cursor.
        app.camera.toolbar_zoom(1.7);
        frame(&mut app, &ctx, vec![]);
        let viewport = app.camera.viewport_for_test();
        let cursor = viewport.center() + vec2(120.0, 45.0);
        let world = app.camera.world_at(viewport, cursor);
        let expected = Position {
            x: world.x.round() as i32,
            y: world.y.round() as i32,
        };
        frame(
            &mut app,
            &ctx,
            vec![Event::PointerMoved(cursor), Event::Paste(marker.clone())],
        );
        assert_eq!(app.workspace.topology.nodes().count(), 5);
        assert_eq!(app.workspace.topology.links().count(), 3);
        assert!(app.workspace.topology.node(external).is_some());
        assert_eq!(app.workspace.undo.len(), original_history + 1);
        assert_eq!(app.workspace.revision, original_revision + 1);
        let pasted = app.diagram.selected.clone();
        assert_eq!(pasted.len(), 2);
        assert!(pasted.is_disjoint(&BTreeSet::from([a, b, external])));
        assert_eq!(bbox_center(&app, &pasted), expected);
        let pasted_project = app.workspace.topology.clone();
        assert!(pasted_project.links().any(|(id, link)| {
            link.ends.iter().all(|end| pasted.contains(&end.node))
                && pasted_project.cable_bend(id).is_some()
        }));

        // Cut is a single undo entry, replaces the marker, and retains the
        // detached snapshot so the user can paste repeatedly later.
        frame(&mut app, &ctx, vec![Event::Cut]);
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        assert_eq!(app.workspace.topology.links().count(), 2);
        assert_eq!(app.workspace.undo.len(), original_history + 2);
        let cut_marker = app.clipboard.marker().unwrap().to_owned();
        assert_ne!(cut_marker, marker);
        frame(&mut app, &ctx, vec![Event::Paste(marker)]);
        assert_eq!(app.workspace.topology.nodes().count(), 3);

        let command = Modifiers {
            command: true,
            mac_cmd: true,
            ..Modifiers::NONE
        };
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        };
        frame(&mut app, &ctx, vec![key(Key::Z, command)]);
        assert_eq!(app.workspace.topology, pasted_project);
        frame(&mut app, &ctx, vec![key(Key::Y, ctrl)]);
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        frame(&mut app, &ctx, vec![key(Key::Z, ctrl)]);
        assert_eq!(app.workspace.topology, pasted_project);

        app.diagram.selected = pasted.clone();
        app.workspace.selected = pasted.iter().next().copied();
        frame(&mut app, &ctx, vec![key(Key::Backspace, Modifiers::NONE)]);
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        frame(&mut app, &ctx, vec![key(Key::Z, ctrl)]);
        assert_eq!(app.workspace.topology, pasted_project);
        frame(&mut app, &ctx, vec![key(Key::Y, command)]);
        assert_eq!(app.workspace.topology.nodes().count(), 3);

        // Physical Ctrl+V on Mac requests actual OS clipboard content before
        // pasting. A foreign clipboard event never restores a stale group.
        let raw_ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::NONE
        };
        let viewport = app.camera.viewport_for_test();
        let cursor = viewport.center();
        let world = app.camera.world_at(viewport, cursor);
        let expected = Position {
            x: world.x.round() as i32,
            y: world.y.round() as i32,
        };
        let output = frame(
            &mut app,
            &ctx,
            vec![Event::PointerMoved(cursor), key(Key::V, raw_ctrl)],
        );
        assert!(output.viewport_output.values().any(|v| {
            v.commands
                .iter()
                .any(|command| matches!(command, egui::ViewportCommand::RequestPaste))
        }));
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        frame(
            &mut app,
            &ctx,
            vec![Event::Paste("another application".into())],
        );
        assert_eq!(app.workspace.topology.nodes().count(), 3);
        frame(&mut app, &ctx, vec![key(Key::V, raw_ctrl)]);
        frame(
            &mut app,
            &ctx,
            vec![
                Event::PointerMoved(cursor + vec2(50.0, 50.0)),
                Event::Paste(cut_marker),
            ],
        );
        assert_eq!(app.workspace.topology.nodes().count(), 5);
        assert_eq!(
            bbox_center(&app, &app.diagram.selected),
            expected,
            "anchor captured on paste key press"
        );
    }

    #[test]
    fn actual_single_device_center_at_multiple_zooms_and_forward_delete() {
        let ctx = egui::Context::default();
        let (mut app, a, _, _) = fixture(&ctx);
        let pos = point(&app, a);
        click(&mut app, &ctx, pos, Modifiers::NONE);
        frame(&mut app, &ctx, vec![Event::Copy]);
        let marker = app.clipboard.marker().unwrap().to_owned();
        for zoom in [0.5, 2.0] {
            app.camera.toolbar_zoom(zoom);
            frame(&mut app, &ctx, vec![]);
            let viewport = app.camera.viewport_for_test();
            let cursor = viewport.center() - vec2(80.0, 45.0);
            let world = app.camera.world_at(viewport, cursor);
            let expected = Position {
                x: world.x.round() as i32,
                y: world.y.round() as i32,
            };
            let before = app.workspace.topology.nodes().count();
            frame(
                &mut app,
                &ctx,
                vec![Event::PointerMoved(cursor), Event::Paste(marker.clone())],
            );
            assert_eq!(app.workspace.topology.nodes().count(), before + 1);
            assert_eq!(app.diagram.selected.len(), 1);
            assert_eq!(bbox_center(&app, &app.diagram.selected), expected);
            assert_eq!(
                app.workspace.topology.links().count(),
                2,
                "single device has no internal cables"
            );
            frame(&mut app, &ctx, vec![key(Key::Delete, Modifiers::NONE)]);
            assert_eq!(app.workspace.topology.nodes().count(), before);
        }
    }

    #[test]
    fn text_focus_device_panel_modal_and_external_clipboard_do_not_mutate_canvas() {
        let ctx = egui::Context::default();
        let (mut app, a, b, _) = fixture(&ctx);
        app.diagram.selected = BTreeSet::from([a, b]);
        app.workspace.selected = Some(a);
        let before = app.workspace.topology.clone();

        // Raw Ctrl+C is the non-command key on macOS and is still accepted
        // when Canvas owns the keyboard.
        frame(
            &mut app,
            &ctx,
            vec![key(
                Key::C,
                Modifiers {
                    ctrl: true,
                    ..Modifiers::NONE
                },
            )],
        );
        let marker = app.clipboard.marker().unwrap().to_owned();
        let mut text = String::new();
        let field = egui::Id::new("canvas-clipboard-focus-test");
        let run_text = |app: &mut Desktop, ctx: &egui::Context, text: &mut String, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    app.prepare_schematic_input(ctx);
                    egui::TopBottomPanel::top("focus-test-panel").show(ctx, |ui| {
                        ui.add(egui::TextEdit::singleline(text).id(field))
                            .request_focus();
                    });
                    app.canvas(ctx);
                },
            )
        };
        let _ = run_text(&mut app, &ctx, &mut text, vec![]);
        let ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        };
        let _ = run_text(
            &mut app,
            &ctx,
            &mut text,
            vec![
                Event::Copy,
                Event::Cut,
                key(Key::Z, ctrl),
                key(Key::Y, ctrl),
                key(Key::Delete, Modifiers::NONE),
                Event::Paste(marker.clone()),
            ],
        );
        assert_eq!(app.workspace.topology, before);
        assert_eq!(app.clipboard.marker(), Some(marker.as_str()));
        ctx.memory_mut(|m| m.surrender_focus(field));
        // Pending Ctrl+V response arrives after ownership changes to a
        // text field; marker must not be sent to that field.
        app.clipboard.request = Some((Position { x: 0, y: 0 }, ctx.input(|i| i.time) + 1.0));
        text.clear();
        let _ = run_text(
            &mut app,
            &ctx,
            &mut text,
            vec![Event::Paste(marker.clone())],
        );
        assert!(text.is_empty(), "deferred marker leaked into focused text");
        assert_eq!(app.workspace.topology, before);
        ctx.memory_mut(|m| m.surrender_focus(field));
        app.device_windows.insert(a);
        let panel_id = device_panels::id(a);
        let console_id = egui::Id::new("virtual-terminal-input-test");
        let run_panel = |app: &mut Desktop, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1120.0, 710.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::Window::new("Virtual CLI")
                        .id(panel_id)
                        .show(ctx, |ui| {
                            let mut line = String::new();
                            ui.add(egui::TextEdit::singleline(&mut line).id(console_id))
                                .request_focus();
                        });
                    app.canvas(ctx);
                },
            )
        };
        let _ = run_panel(&mut app, vec![]);
        assert!(device_panels::owns_keyboard(&ctx, &app.device_windows));
        let _ = run_panel(
            &mut app,
            vec![
                key(Key::C, Modifiers::CTRL),
                key(Key::Z, ctrl),
                Event::Cut,
                key(Key::Delete, Modifiers::NONE),
            ],
        );
        assert_eq!(app.workspace.topology, before);
        assert_eq!(app.clipboard.marker(), Some(marker.as_str()));
        ctx.memory_mut(|m| m.surrender_focus(console_id));
        app.pending_file = Some(crate::FileAction::New);
        frame(
            &mut app,
            &ctx,
            vec![
                Event::Cut,
                key(Key::Backspace, Modifiers::NONE),
                Event::Paste(marker.clone()),
            ],
        );
        assert_eq!(app.workspace.topology, before);
    }
}
