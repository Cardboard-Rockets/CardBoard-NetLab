//! Shared presentation and line editing for the virtual CLI and PC prompt.
//! This is deliberately not a host process or a shell.
use crate::egui::{self, Color32, Event, Key, Modifiers, RichText, Sense, Stroke};
use std::collections::VecDeque;

const COMMANDS: usize = 128;
const PASTE_LIMIT: usize = 64 * 1024;
const BACKGROUND: Color32 = Color32::from_rgb(16, 22, 29);
const FOREGROUND: Color32 = Color32::from_rgb(221, 231, 238);
const PROMPT: Color32 = Color32::from_rgb(124, 214, 185);

#[derive(Default)]
pub(super) struct LineEditor {
    commands: VecDeque<String>,
    index: Option<usize>,
    draft: String,
    queued: VecDeque<String>,
    saw_prompt: bool,
}

pub(super) enum Action {
    None,
    Submit(String),
    Complete,
    Help,
    Interrupt,
    Clear,
    EndConfig,
    PasteRejected,
}

impl LineEditor {
    pub(super) fn remember(&mut self, line: &str) {
        self.index = None;
        self.draft.clear();
        if line.trim().is_empty() || self.commands.back().is_some_and(|last| last == line) {
            return;
        }
        if self.commands.len() == COMMANDS {
            self.commands.pop_front();
        }
        self.commands.push_back(line.to_owned());
    }

    fn recall(&mut self, input: &mut String, previous: bool) {
        if self.commands.is_empty() {
            return;
        }
        if previous {
            let index = self.index.map_or_else(
                || {
                    self.draft.clone_from(input);
                    self.commands.len() - 1
                },
                |i| i.saturating_sub(1),
            );
            self.index = Some(index);
            input.clone_from(&self.commands[index]);
        } else if let Some(index) = self.index {
            if index + 1 < self.commands.len() {
                self.index = Some(index + 1);
                input.clone_from(&self.commands[index + 1]);
            } else {
                *input = std::mem::take(&mut self.draft);
                self.index = None;
            }
        }
    }

    pub(super) fn clear_queue(&mut self) {
        self.queued.clear();
    }

    pub(super) fn refocus(&mut self) {
        self.saw_prompt = false;
    }

    fn reset_history_cursor(&mut self) {
        self.index = None;
        self.draft.clear();
    }

    fn paste_lines(&mut self, input: &mut String, paste: &str, limit: usize) -> bool {
        let normalized = paste.replace("\r\n", "\n").replace('\r', "\n");
        let value = format!("{input}{normalized}");
        if value.len() > PASTE_LIMIT
            || value.split('\n').count() > COMMANDS
            || value.lines().any(|line| line.len() > limit)
        {
            return false;
        }
        let mut pieces = value.split('\n').peekable();
        while let Some(line) = pieces.next() {
            if pieces.peek().is_some() {
                if !line.trim().is_empty() {
                    self.queued.push_back(line.to_owned());
                }
            } else {
                *input = line.to_owned();
            }
        }
        self.reset_history_cursor();
        true
    }

    #[allow(clippy::too_many_arguments)] // One pane: editor, transcript, prompt and CLI-specific limits.
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        salt: impl std::hash::Hash,
        prompt: &str,
        input: &mut String,
        transcript: &VecDeque<String>,
        limit: usize,
        ios: bool,
    ) -> Action {
        let masked = prompt == "Password:";
        if masked {
            self.queued.clear();
        }
        let mut action = Action::None;
        let panel_id = ui.make_persistent_id(salt);
        let field_id = panel_id.with("line");
        let initial_focus = !self.saw_prompt;
        self.saw_prompt = true;
        egui::Frame::new()
            .fill(BACKGROUND)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(55, 73, 85)))
            .corner_radius(5)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.visuals_mut().override_text_color = Some(FOREGROUND);
                ui.visuals_mut().selection.bg_fill = Color32::from_rgb(44, 91, 112);
                ui.visuals_mut().selection.stroke = Stroke::new(1.5_f32, PROMPT);
                ui.spacing_mut().item_spacing.y = 1.0;
                let viewport_height = ui.available_height().max(42.0);
                egui::ScrollArea::vertical()
                    .id_salt(panel_id)
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .max_height(viewport_height)
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for line in transcript {
                            let color = if line.starts_with("Error ") || line.starts_with("Ошибка ") {
                                Color32::from_rgb(255, 164, 157)
                            } else {
                                FOREGROUND
                            };
                            ui.add(
                                egui::Label::new(RichText::new(line).monospace().color(color))
                                    .selectable(true)
                                    .wrap(),
                            );
                        }
                        if initial_focus {
                            ui.memory_mut(|m| m.request_focus(field_id));
                        }
                        let focused = ui.memory(|m| m.has_focus(field_id));
                        let mut cursor_index = None;
                        let mut submit = false;
                        let mut next_input = None;
                        if focused {
                            let cursor = egui::TextEdit::load_state(ui.ctx(), field_id)
                                .and_then(|state| state.cursor.char_range())
                                .map_or(input.chars().count(), |r| r.primary.index)
                                .min(input.chars().count());
                            let selected = egui::TextEdit::load_state(ui.ctx(), field_id)
                                .and_then(|state| state.cursor.char_range())
                                .is_some_and(|range| !range.is_empty());
                            if key(ui, true, Key::C) || copy_interrupt(ui, selected) {
                                // Preserve macOS Cmd+C. Plain Ctrl+C is a terminal interrupt.
                                ui.input_mut(|i| i.events.retain(|e| !matches!(e, Event::Copy)));
                                self.queued.clear();
                                self.reset_history_cursor();
                                action = Action::Interrupt;
                            } else if key(ui, true, Key::L) {
                                action = Action::Clear;
                            } else if ios && key(ui, true, Key::Z) {
                                self.queued.clear();
                                self.reset_history_cursor();
                                action = Action::EndConfig;
                            } else if key(ui, false, Key::ArrowUp) || key(ui, true, Key::P) {
                                if !masked { self.recall(input, true); }
                                cursor_index = Some(input.chars().count());
                            } else if key(ui, false, Key::ArrowDown) || key(ui, true, Key::N) {
                                if !masked { self.recall(input, false); }
                                cursor_index = Some(input.chars().count());
                            } else if key(ui, true, Key::A) {
                                cursor_index = Some(0);
                            } else if key(ui, true, Key::E) {
                                cursor_index = Some(input.chars().count());
                            } else if key(ui, true, Key::B) {
                                cursor_index = Some(cursor.saturating_sub(1));
                            } else if key(ui, true, Key::F) {
                                cursor_index = Some((cursor + 1).min(input.chars().count()));
                            } else if key(ui, true, Key::U) {
                                cursor_index = Some(erase(input, 0, cursor));
                            } else if key(ui, true, Key::K) {
                                cursor_index = Some(erase(input, cursor, input.chars().count()));
                            } else if key(ui, true, Key::W) {
                                let start = previous_word(input, cursor);
                                cursor_index = Some(erase(input, start, cursor));
                            } else if key(ui, true, Key::D) {
                                cursor_index = Some(erase(input, cursor, cursor + 1));
                            } else if key(ui, true, Key::H) {
                                cursor_index = Some(erase(input, cursor.saturating_sub(1), cursor));
                            } else if ios && key(ui, false, Key::Tab) {
                                action = Action::Complete;
                            } else if key(ui, false, Key::Enter) {
                                submit = true;
                            }
                            let paste = ui.input_mut(|i| {
                                let pos = i.events.iter().position(|event| {
                                    matches!(event, Event::Paste(text) if text.contains(['\r', '\n']))
                                });
                                pos.and_then(|p| match i.events.remove(p) {
                                    Event::Paste(text) => Some(text),
                                    _ => None,
                                })
                            });
                            if let Some(paste) = paste {
                                if !masked && self.paste_lines(input, &paste, limit) {
                                    cursor_index = Some(input.chars().count());
                                } else {
                                    action = Action::PasteRejected;
                                }
                            }
                            if matches!(action, Action::None) && !submit {
                                next_input = self.queued.pop_front();
                            }
                        }
                        if let Some(index) = cursor_index {
                            set_cursor(ui.ctx(), field_id, index);
                        }
                        let mut field = ui
                            .horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                ui.label(RichText::new(prompt).monospace().color(PROMPT));
                                egui::TextEdit::singleline(input)
                                    .password(masked)
                                    .id(field_id)
                                    .font(egui::TextStyle::Monospace)
                                    .text_color(FOREGROUND)
                                    .desired_width(ui.available_width().max(24.0))
                                    .margin(egui::Margin::ZERO)
                                    .char_limit(limit)
                                    .frame(false)
                                    .lock_focus(ios)
                                    .show(ui)
                            })
                            .inner;
                        let hint = ios && !masked
                            && field.response.changed()
                            && input.ends_with('?')
                            && matches!(action, Action::None);
                        if hint {
                            input.pop();
                            action = Action::Help;
                        } else if matches!(action, Action::None) {
                            if let Some(line) = next_input {
                                action = Action::Submit(line);
                            } else if submit {
                                action = Action::Submit(std::mem::take(input));
                            } else if field.response.changed() {
                                self.reset_history_cursor();
                            }
                        }
                        if !matches!(action, Action::None) || cursor_index.is_some() {
                            if !field.response.has_focus() {
                                field.response.request_focus();
                            }
                            let cursor = egui::text::CCursor::new(input.chars().count());
                            if matches!(action, Action::Submit(_) | Action::Help | Action::Complete | Action::Interrupt | Action::EndConfig) {
                                field.state.cursor.set_char_range(Some(egui::text::CCursorRange::one(cursor)));
                                field.state.store(ui.ctx(), field_id);
                            }
                            ui.ctx().request_repaint();
                        }
                        let blank = ui.allocate_response(
                            egui::vec2(ui.available_width(), ui.available_height().max(0.0)),
                            Sense::click(),
                        );
                        if blank.clicked() {
                            ui.memory_mut(|m| m.request_focus(field_id));
                        }
                        // A new request_focus replaces egui's event filter. Keep
                        // arrows bound to the command editor rather than GUI traversal.
                        ui.memory_mut(|m| {
                            if m.has_focus(field_id) {
                                m.set_focus_lock_filter(field_id, egui::EventFilter {
                                    tab: ios,
                                    horizontal_arrows: true,
                                    vertical_arrows: true,
                                    ..Default::default()
                                });
                            }
                        });
                    });
            });
        if !self.queued.is_empty() {
            ui.ctx().request_repaint();
        }
        action
    }

    // Completion/help can change a line outside TextEdit; this also handles keyboard focus.
    pub(super) fn cursor_to_end(&self, ui: &egui::Ui, salt: impl std::hash::Hash, input: &str) {
        let id = ui.make_persistent_id(salt).with("line");
        set_cursor(ui.ctx(), id, input.chars().count());
        ui.memory_mut(|m| {
            if !m.has_focus(id) {
                m.request_focus(id);
            }
            m.set_focus_lock_filter(
                id,
                egui::EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    ..Default::default()
                },
            );
        });
    }
}

fn set_cursor(ctx: &egui::Context, id: egui::Id, index: usize) {
    let mut state = egui::TextEdit::load_state(ctx, id).unwrap_or_default();
    state
        .cursor
        .set_char_range(Some(egui::text::CCursorRange::one(
            egui::text::CCursor::new(index),
        )));
    state.store(ctx, id);
}

// On Windows winit translates Ctrl+C into Event::Copy instead of a key
// event. Selection and explicit Ctrl+Shift+C still operate as clipboard copy.
fn copy_interrupt(ui: &mut egui::Ui, selected: bool) -> bool {
    if selected {
        return false;
    }
    ui.input_mut(|input| {
        let modifiers = input.modifiers;
        if !modifiers.ctrl
            || !modifiers.command
            || modifiers.mac_cmd
            || modifiers.shift
            || modifiers.alt
        {
            return false;
        }
        let copy = input.events.iter().any(|e| matches!(e, Event::Copy));
        if copy {
            input.events.retain(|e| !matches!(e, Event::Copy));
        }
        copy
    })
}

#[cfg(test)]
#[test]
fn windows_copy_event_interrupts_only_unselected_terminal_input() {
    let ctx = egui::Context::default();
    let ctrl = Modifiers {
        ctrl: true,
        command: true,
        ..Modifiers::NONE
    };
    for (modifiers, selected, expected) in [
        (ctrl, false, true),
        (ctrl, true, false),
        (
            Modifiers {
                shift: true,
                ..ctrl
            },
            false,
            false,
        ),
        (
            Modifiers {
                mac_cmd: true,
                command: true,
                ..Modifiers::NONE
            },
            false,
            false,
        ),
    ] {
        let _ = ctx.run(
            egui::RawInput {
                modifiers,
                events: vec![Event::Copy],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    assert_eq!(copy_interrupt(ui, selected), expected);
                    assert_eq!(
                        ui.input(|input| input.events.contains(&Event::Copy)),
                        !expected
                    );
                });
            },
        );
    }
}

fn key(ui: &mut egui::Ui, ctrl: bool, key: Key) -> bool {
    ui.input_mut(|i| {
        let mut pressed = false;
        i.events.retain(|event| {
            let hit = matches!(event,
                Event::Key { key: actual, modifiers, pressed: true, .. } if *actual == key &&
                if ctrl {
                    modifiers.ctrl && !modifiers.mac_cmd && !modifiers.shift && !modifiers.alt
                } else {
                    modifiers.matches_exact(Modifiers::NONE)
                }
            );
            pressed |= hit;
            !hit
        });
        pressed
    })
}

fn erase(input: &mut String, start: usize, end: usize) -> usize {
    let byte = |at| {
        input
            .char_indices()
            .nth(at)
            .map_or(input.len(), |(index, _)| index)
    };
    let a = byte(start);
    let b = byte(end);
    input.replace_range(a..b, "");
    start
}

fn previous_word(input: &str, cursor: usize) -> usize {
    let prefix: Vec<_> = input.chars().take(cursor).collect();
    let mut i = prefix.len();
    while i > 0 && prefix[i - 1].is_whitespace() {
        i -= 1;
    }
    while i > 0 && !prefix[i - 1].is_whitespace() {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_keeps_draft_and_bounded_unique_commands() {
        let mut editor = LineEditor::default();
        for cmd in ["enable", "conf t", "show ip route", "show ip route"] {
            editor.remember(cmd);
        }
        let mut input = String::from("new line");
        for expected in ["show ip route", "conf t", "enable", "enable"] {
            editor.recall(&mut input, true);
            assert_eq!(input, expected);
        }
        for expected in ["conf t", "show ip route", "new line", "new line"] {
            editor.recall(&mut input, false);
            assert_eq!(input, expected);
        }
        for i in 0..COMMANDS + 5 {
            editor.remember(&i.to_string());
        }
        assert_eq!(editor.commands.len(), COMMANDS);
        assert_eq!(editor.commands.front().unwrap(), "5");
    }

    #[test]
    fn paste_is_ordered_and_rejects_oversized_script_without_mutation() {
        let mut editor = LineEditor::default();
        let mut input = String::from("con");
        assert!(editor.paste_lines(&mut input, "f t\r\nint g0/0\r\nshutdown", 513));
        assert_eq!(editor.queued, ["conf t", "int g0/0"]);
        assert_eq!(input, "shutdown");
        assert!(!editor.paste_lines(&mut input, &"x".repeat(514), 513));
        assert_eq!(input, "shutdown");
        assert_eq!(editor.queued.len(), 2);
    }

    #[test]
    fn emacs_editing_never_slices_inside_utf8() {
        let mut line = String::from("show порт");
        let cursor = line.chars().count();
        let start = previous_word(&line, cursor);
        assert_eq!(erase(&mut line, start, cursor), 5);
        assert_eq!(line, "show ");
        assert_eq!(erase(&mut line, 0, 5), 0);
        assert!(line.is_empty());
    }

    #[test]
    fn focused_terminal_accepts_keyboard_history_and_interrupt() {
        let ctx = egui::Context::default();
        let mut editor = LineEditor::default();
        editor.remember("enable");
        let mut line = String::from("draft");
        let output = VecDeque::from([String::from("Router> show interfaces")]);
        let mut frame = |events| {
            let mut action = Action::None;
            let _ = ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        action = editor.show(
                            ui,
                            "test-terminal",
                            "Router>",
                            &mut line,
                            &output,
                            513,
                            true,
                        );
                    });
                },
            );
            (action, line.clone())
        };
        let key = |key, modifiers| Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        frame(vec![]);
        assert_eq!(frame(vec![key(Key::ArrowUp, Modifiers::NONE)]).1, "enable");
        assert_eq!(frame(vec![key(Key::ArrowDown, Modifiers::NONE)]).1, "draft");
        assert!(matches!(
            frame(vec![key(Key::C, Modifiers::CTRL)]).0,
            Action::Interrupt
        ));
        assert!(
            matches!(frame(vec![key(Key::Enter, Modifiers::NONE)]).0, Action::Submit(line) if line == "draft")
        );
    }
}
