use crate::{Locale, NodeId, Profile, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::ntp::Config;

use super::label;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Offset,
    Stale,
    Server,
}

struct Draft {
    node: NodeId,
    revision: u64,
    source: Option<Config>,
    enabled: bool,
    offset: String,
}

impl Draft {
    fn load(workspace: &Workspace, node: NodeId) -> Self {
        let source = workspace.topology.ntp_config(node, false);
        let config = source.unwrap_or_default();
        Self {
            node,
            revision: workspace.revision,
            source,
            enabled: config.enabled,
            offset: config.offset_ms().to_string(),
        }
    }

    fn config(&self) -> Result<Option<Config>, Problem> {
        let offset = self
            .offset
            .trim()
            .parse::<i32>()
            .map_err(|_| Problem::Offset)?;
        let value = Config::new(self.enabled, offset).ok_or(Problem::Offset)?;
        Ok((value != Config::default() || self.source.is_some()).then_some(value))
    }

    fn stale(&self, workspace: &Workspace) -> bool {
        workspace.revision != self.revision
            || workspace.topology.ntp_config(self.node, false) != self.source
    }

    fn save(&self, workspace: &mut Workspace) -> Result<(), Problem> {
        if self.stale(workspace) {
            return Err(Problem::Stale);
        }
        if !workspace
            .topology
            .node(self.node)
            .is_some_and(|device| device.profile == Profile::Server)
        {
            return Err(Problem::Server);
        }
        let next = self.config()?;
        if next == self.source {
            return Ok(());
        }
        let before = workspace.topology.clone();
        workspace
            .gui_console()
            .cli_set_running_ntp_config(self.node, next)
            .map_err(|_| Problem::Server)?;
        workspace.record_history(before);
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    feedback: Option<Result<(), Problem>>,
}

impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let refresh = self.draft.as_ref().is_none_or(|draft| {
            draft.node != node || (draft.stale(workspace) && draft.config() == Ok(draft.source))
        });
        if refresh {
            self.draft = Some(Draft::load(workspace, node));
            self.feedback = None;
        }
        let Some(draft) = &mut self.draft else { return };
        let stale = draft.stale(workspace);
        let current = workspace
            .topology
            .ntp_config(node, false)
            .unwrap_or_default();
        ui.heading(tr("NTP time service", "Служба времени NTP"));
        ui.label(tr(
            "Virtual clock only. The system clock is not changed.",
            "Только виртуальные часы. Системное время не меняется.",
        ));
        ui.label(if current.enabled {
            tr(
                "Running: listening on UDP 123",
                "Текущая конфигурация: слушает UDP 123",
            )
        } else {
            tr(
                "Running: service off",
                "Текущая конфигурация: служба отключена",
            )
        });
        let enabled_changed = ui
            .checkbox(&mut draft.enabled, tr("Enable NTP", "Включить NTP"))
            .changed();
        let offset_label = ui.label(tr(
            "Server clock offset (ms)",
            "Смещение часов сервера (мс)",
        ));
        let offset_input = ui
            .add(
                egui::TextEdit::singleline(&mut draft.offset)
                    .char_limit(12)
                    .desired_width(112.0),
            )
            .labelled_by(offset_label.id);
        let candidate = draft.config();
        if enabled_changed || offset_input.changed() {
            self.feedback = None;
        }
        if candidate == Err(Problem::Offset) {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "Enter an integer from −86400000 to 86400000.",
                    "Введите целое число от −86400000 до 86400000.",
                ),
            );
        }
        if stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr(
                    "The project changed. Reload the current settings before editing.",
                    "Проект изменился. Загрузите текущие настройки перед редактированием.",
                ),
            );
        }
        let mut reload = false;
        let mut apply = false;
        ui.horizontal_wrapped(|ui| {
            apply = ui
                .add_enabled(
                    !stale && candidate.is_ok_and(|config| config != draft.source),
                    egui::Button::new(tr("Apply", "Применить")),
                )
                .clicked();
            if stale || candidate != Ok(draft.source) {
                reload = ui
                    .button(tr("Reload settings", "Загрузить настройки"))
                    .clicked();
            }
        });
        if apply {
            let result = draft.save(workspace);
            if result.is_ok() {
                *draft = Draft::load(workspace, node);
            }
            self.feedback = Some(result);
        } else if reload {
            *draft = Draft::load(workspace, node);
            self.feedback = None;
        }
        match self.feedback {
            Some(Ok(())) => {
                ui.label(tr(
                    "Applied to the running configuration.",
                    "Текущая конфигурация обновлена.",
                ));
            }
            Some(Err(Problem::Server)) => {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    tr(
                        "NTP requires a virtual Server.",
                        "Для NTP нужен виртуальный сервер.",
                    ),
                );
            }
            // Field and stale errors are already displayed adjacent to controls.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use std::io::Cursor;

    fn server() -> (Workspace, NodeId) {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let id = workspace.topology.nodes().next().unwrap().0;
        (workspace, id)
    }

    #[test]
    fn config_validation_stale_draft_and_no_op_preserve_history() {
        let (mut workspace, id) = server();
        let mut draft = Draft::load(&workspace, id);
        let revision = workspace.revision;
        draft.save(&mut workspace).unwrap();
        assert_eq!(workspace.revision, revision);
        draft.enabled = true;
        for invalid in ["", "1.5", "86400001", "-86400001", "99999999999"] {
            draft.offset = invalid.into();
            assert_eq!(draft.save(&mut workspace), Err(Problem::Offset));
        }
        assert_eq!(workspace.revision, revision);
        draft.offset = "+200".into();
        let mut competing = Draft::load(&workspace, id);
        competing.enabled = true;
        competing.offset = "400".into();
        draft.save(&mut workspace).unwrap();
        assert_eq!(workspace.revision, revision + 1);
        assert_eq!(competing.save(&mut workspace), Err(Problem::Stale));
        assert_eq!(
            workspace.topology.ntp_config(id, false),
            Config::new(true, 200)
        );
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.ntp_config(id, false), None);
    }

    #[test]
    fn disabling_keeps_offset_and_archives_leave_startup_separate() {
        let (mut workspace, id) = server();
        let mut draft = Draft::load(&workspace, id);
        draft.enabled = true;
        draft.offset = "-600".into();
        draft.save(&mut workspace).unwrap();
        workspace.topology.copy_running_to_startup(id).unwrap();
        let mut draft = Draft::load(&workspace, id);
        draft.enabled = false;
        draft.save(&mut workspace).unwrap();
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &workspace.topology).unwrap();
        let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
        assert_eq!(reopened.ntp_config(id, false), Config::new(false, -600));
        assert_eq!(reopened.ntp_config(id, true), Config::new(true, -600));
        reopened.restore_startup(id).unwrap();
        assert_eq!(reopened.ntp_config(id, false), Config::new(true, -600));
    }

    #[test]
    fn server_editor_is_narrow_with_errors_in_both_languages() {
        let (mut workspace, id) = server();
        let before = workspace.topology.clone();
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            for state in 0..3 {
                let mut draft = Draft::load(&workspace, id);
                if state != 0 {
                    draft.offset = "100000001".into();
                }
                if state == 2 {
                    draft.revision = draft.revision.wrapping_add(1);
                }
                let mut editor = Editor {
                    draft: Some(draft),
                    feedback: None,
                };
                let result = context.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(268.0, 620.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            editor.show(ui, &mut workspace, id, locale);
                            assert!(ui.min_rect().right() <= 268.0);
                        });
                    },
                );
                assert!(!result.shapes.is_empty());
            }
        }
        assert_eq!(workspace.topology, before);
    }
}
