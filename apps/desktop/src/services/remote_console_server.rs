use super::label;
use crate::{Locale, NodeId, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Profile,
    remote_console::{Config, MAX_IDLE_SECONDS, MIN_IDLE_SECONDS, Profile as Lesson},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Saved,
    Stale,
    Invalid,
}

struct Draft {
    node: NodeId,
    revision: u64,
    original: Option<Config>,
    enabled: bool,
    lesson: Lesson,
    idle: u16,
}

impl Draft {
    fn load(workspace: &Workspace, node: NodeId) -> Self {
        let original = workspace.topology.remote_console(node, false);
        Self {
            node,
            revision: workspace.revision,
            original,
            enabled: original.is_some(),
            lesson: original.map_or(Lesson::SshExercise, Config::profile),
            idle: original.map_or(60, Config::idle_seconds),
        }
    }

    fn desired(&self) -> Result<Option<Config>, Outcome> {
        if self.enabled {
            Config::new(0, self.lesson, self.idle)
                .map(Some)
                .ok_or(Outcome::Invalid)
        } else {
            Ok(None)
        }
    }

    fn dirty(&self) -> bool {
        self.desired() != Ok(self.original)
    }

    fn stale(&self, workspace: &Workspace) -> bool {
        self.revision != workspace.revision
            || self.original != workspace.topology.remote_console(self.node, false)
    }

    fn save(&self, workspace: &mut Workspace) -> Outcome {
        if self.stale(workspace) {
            return Outcome::Stale;
        }
        if workspace
            .topology
            .node(self.node)
            .is_none_or(|n| n.profile != Profile::Server)
        {
            return Outcome::Invalid;
        }
        let Ok(desired) = self.desired() else {
            return Outcome::Invalid;
        };
        if desired != self.original {
            let before = workspace.topology.clone();
            if workspace
                .gui_console()
                .cli_set_running_remote_console(self.node, desired)
                .is_err()
            {
                return Outcome::Invalid;
            }
            workspace.record_if_changed(before);
        }
        Outcome::Saved
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    outcome: Option<Outcome>,
}

fn lesson_name(locale: Locale, lesson: Lesson) -> &'static str {
    match lesson {
        Lesson::SshExercise => label(locale, "SSH lesson", "Урок SSH"),
        Lesson::TelnetExercise => label(locale, "Telnet lesson", "Урок Telnet"),
        Lesson::EitherExercise => label(locale, "Either lesson", "Оба урока"),
    }
}

fn status(locale: Locale, config: Option<Config>) -> String {
    config.map_or_else(
        || label(locale, "Off", "Выключено").into(),
        |c| {
            format!(
                "{} · {} {}",
                lesson_name(locale, c.profile()),
                c.idle_seconds(),
                label(locale, "s", "с")
            )
        },
    )
}

impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        if self
            .draft
            .as_ref()
            .is_none_or(|d| d.node != node || (d.stale(ws) && !d.dirty()))
        {
            self.draft = Some(Draft::load(ws, node));
            self.outcome = None;
        }
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        ui.label(tr(
            "This is a lesson, not a real SSH or Telnet service. Only the virtual lab is used.",
            "Это урок, а не настоящий SSH или Telnet. Работает только в виртуальной схеме.",
        ));
        ui.label(format!(
            "{}: {}",
            tr("Running", "Сейчас"),
            status(locale, ws.topology.remote_console(node, false))
        ));
        ui.label(format!(
            "{}: {}",
            tr("Startup", "При загрузке"),
            status(locale, ws.topology.remote_console(node, true))
        ));
        if let Some(port) = ws.topology.node(node).and_then(|n| n.port(0)) {
            ui.weak(format!(
                "{}: {}",
                tr("Virtual network port", "Виртуальный сетевой порт"),
                port.name
            ));
        }
        if ws.topology.host_ipv4(node, false).is_none() {
            ui.weak(tr(
                "Set a static IPv4 address on this server to connect from a PC.",
                "Для подключения с ПК задайте этому серверу статический IPv4.",
            ));
        }
        if !ws
            .topology
            .aaa_config(node, false)
            .is_some_and(|cfg| cfg.administration_enabled)
        {
            ui.weak(tr(
                "Enable the device administration exercise above to allow a practice login.",
                "Для учебного входа включите администрирование устройств выше.",
            ));
        }
        let stale = draft.stale(ws);
        ui.add_enabled_ui(!stale, |ui| {
            if ui
                .checkbox(&mut draft.enabled, tr("Enable lesson", "Включить урок"))
                .changed()
            {
                self.outcome = None;
            }
            if draft.enabled {
                let before = (draft.lesson, draft.idle);
                egui::ComboBox::from_id_salt(("virtual-console-lesson", node.get()))
                    .truncate()
                    .width(ui.available_width().min(190.0))
                    .selected_text(lesson_name(locale, draft.lesson))
                    .show_ui(ui, |ui| {
                        for mode in [
                            Lesson::SshExercise,
                            Lesson::TelnetExercise,
                            Lesson::EitherExercise,
                        ] {
                            ui.selectable_value(&mut draft.lesson, mode, lesson_name(locale, mode));
                        }
                    });
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr("Idle timeout, seconds", "Тайм-аут бездействия, с"));
                    ui.add(
                        egui::DragValue::new(&mut draft.idle)
                            .range(MIN_IDLE_SECONDS..=MAX_IDLE_SECONDS),
                    );
                });
                if before != (draft.lesson, draft.idle) {
                    self.outcome = None;
                }
            }
        });
        if stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr(
                    "The project changed. Reload before applying.",
                    "Проект изменился. Загрузите актуальные настройки перед применением.",
                ),
            );
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !stale && draft.dirty(),
                    egui::Button::new(tr("Apply", "Применить")),
                )
                .clicked()
            {
                let result = draft.save(ws);
                if result == Outcome::Saved {
                    *draft = Draft::load(ws, node);
                }
                self.outcome = Some(result);
            }
            if ui
                .add_enabled(
                    stale || draft.dirty(),
                    egui::Button::new(tr("Reload settings", "Загрузить настройки")),
                )
                .clicked()
            {
                *draft = Draft::load(ws, node);
                self.outcome = None;
            }
        });
        match self.outcome {
            Some(Outcome::Saved) => {
                ui.label(tr(
                    "Running configuration updated.",
                    "Текущая конфигурация обновлена.",
                ));
            }
            Some(Outcome::Invalid) => {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    tr(
                        "Check the server and idle timeout.",
                        "Проверьте сервер и тайм-аут.",
                    ),
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use std::io::Cursor;

    #[test]
    fn draft_apply_reopen_and_undo_keep_startup_independent() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Server));
        let node = ws.topology.nodes().next().unwrap().0;
        let mut draft = Draft::load(&ws, node);
        let rev = ws.revision;
        assert!(!draft.dirty());
        assert_eq!(draft.save(&mut ws), Outcome::Saved);
        assert_eq!(ws.revision, rev);
        draft.enabled = true;
        draft.idle = 301;
        assert_eq!(draft.save(&mut ws), Outcome::Invalid);
        draft.idle = 15;
        draft.lesson = Lesson::TelnetExercise;
        assert_eq!(draft.save(&mut ws), Outcome::Saved);
        let used = Config::new(0, Lesson::TelnetExercise, 15);
        assert_eq!(ws.topology.remote_console(node, false), used);
        assert_eq!(ws.topology.remote_console(node, true), None);
        assert_eq!(draft.save(&mut ws), Outcome::Stale);
        assert!(ws.history(false));
        assert_eq!(ws.topology.remote_console(node, false), None);
        assert!(ws.history(true));
        assert_eq!(ws.topology.remote_console(node, false), used);
        ws.topology.copy_running_to_startup(node).unwrap();
        let mut draft = Draft::load(&ws, node);
        draft.enabled = false;
        assert_eq!(draft.save(&mut ws), Outcome::Saved);
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(Cursor::new(archive.into_inner()))
            .unwrap()
            .project;
        assert_eq!(reopened.remote_console(node, false), None);
        assert_eq!(reopened.remote_console(node, true), used);
    }

    #[test]
    fn bilingual_narrow_editor_does_not_apply_changes_from_rendering() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Server));
        let node = ws.topology.nodes().next().unwrap().0;
        let ctx = egui::Context::default();
        let before = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            let mut draft = Draft::load(&ws, node);
            draft.enabled = true;
            let mut editor = Editor {
                draft: Some(draft),
                outcome: None,
            };
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| {
                            editor.show(ui, &mut ws, node, locale);
                            assert!(ui.min_rect().right() <= 250.0);
                        })
                        .inner
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(ws.topology, before);
    }
}
