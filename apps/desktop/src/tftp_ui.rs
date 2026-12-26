use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Error as TopologyError,
    tftp::{Config, FileError, FileName, MAX_FILE_BYTES, MAX_FILES, MAX_NAME_BYTES},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Name,
    File(FileError),
    NoFile,
    Quota,
    Stale,
    Server,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |a, b| label(locale, a, b);
        match self {
            Self::Name => tr(
                "Use letters A–Z, digits, dot, dash or underscore. Start with a letter or digit.",
                "Начните с латинской буквы или цифры. Также можно использовать точку, дефис и подчёркивание.",
            ),
            Self::File(FileError::AlreadyExists) => tr(
                "That file already exists. Choose a different name.",
                "Этот файл уже есть. Укажите другое имя.",
            ),
            Self::File(FileError::TooLarge) => {
                tr("The text exceeds 16 KiB.", "Текст превышает 16 КиБ.")
            }
            Self::File(FileError::StorageFull) => tr(
                "The server store is full (16 files or 64 KiB).",
                "Хранилище сервера заполнено (16 файлов или 64 КиБ).",
            ),
            Self::NoFile => tr("This file is no longer present.", "Этого файла больше нет."),
            Self::Quota => tr(
                "The project TFTP storage is full, including startup copies.",
                "Хранилище TFTP проекта заполнено с учётом стартовых копий.",
            ),
            Self::Stale => tr(
                "The project changed. Review the current files and try again.",
                "Проект изменился. Проверьте текущие файлы и повторите действие.",
            ),
            Self::Server => tr(
                "TFTP is available on servers only.",
                "TFTP доступен только на сервере.",
            ),
        }
    }
}

fn update(
    workspace: &mut Workspace,
    id: NodeId,
    expected: u64,
    change: impl FnOnce(&mut Config) -> Result<(), Problem>,
) -> Result<(), Problem> {
    if workspace.revision != expected {
        return Err(Problem::Stale);
    }
    let old = workspace.topology.tftp_config(id, false);
    let mut next = old.cloned().unwrap_or_default();
    change(&mut next)?;
    if old.map_or(next == Config::default(), |old| old == &next) {
        return Ok(());
    }
    let before = workspace.topology.clone();
    workspace
        .gui_console()
        .cli_set_running_tftp_config(id, Some(next))
        .map_err(|why| match why {
            TopologyError::TftpProjectStorageFull => Problem::Quota,
            _ => Problem::Server,
        })?;
    workspace.record_history(before);
    Ok(())
}

#[derive(Default)]
pub(crate) struct ServerEditor {
    name: String,
    body: String,
    selected: Option<String>,
    pending_remove: Option<(String, u64)>,
    problem: Option<Problem>,
}

impl ServerEditor {
    fn add(&self, workspace: &mut Workspace, id: NodeId, revision: u64) -> Result<(), Problem> {
        let name = FileName::parse(&self.name).ok_or(Problem::Name)?;
        update(workspace, id, revision, |config| {
            config
                .files
                .check_insert(name, self.body.len())
                .map_err(Problem::File)?;
            config
                .files
                .insert(name, self.body.as_bytes().to_vec())
                .map_err(Problem::File)
        })
    }

    fn remove(
        workspace: &mut Workspace,
        id: NodeId,
        revision: u64,
        name: &str,
    ) -> Result<(), Problem> {
        let name = FileName::parse(name).ok_or(Problem::Name)?;
        update(workspace, id, revision, |config| {
            config.files.remove(name).map(|_| ()).ok_or(Problem::NoFile)
        })
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        let mut flags = workspace
            .topology
            .tftp_config(id, false)
            .map(|config| (config.enabled, config.allow_writes))
            .unwrap_or_default();
        let initial = flags;

        ui.heading(tr("TFTP service", "Служба TFTP"));
        ui.label(tr(
            "Files stay in this project. The service uses the virtual network only.",
            "Файлы хранятся в проекте. Служба работает только в виртуальной сети.",
        ));
        ui.checkbox(&mut flags.0, tr("Enable TFTP", "Включить TFTP"));
        ui.add_enabled_ui(flags.0, |ui| {
            ui.checkbox(
                &mut flags.1,
                tr(
                    "Allow clients to upload new files",
                    "Разрешить клиентам загружать новые файлы",
                ),
            );
        });
        if flags != initial {
            self.problem = update(workspace, id, workspace.revision, |config| {
                (config.enabled, config.allow_writes) = flags;
                Ok(())
            })
            .err();
        }

        ui.separator();
        let config = workspace.topology.tftp_config(id, false);
        let file_count = config.map_or(0, |cfg| cfg.files.iter().count());
        ui.strong(format!(
            "{} ({file_count}/{MAX_FILES})",
            tr("Virtual files", "Виртуальные файлы")
        ));
        let mut confirmed = None;
        if let Some(config) = config.filter(|_| file_count != 0) {
            egui::ComboBox::from_id_salt(("tftp-file", id.get()))
                .width(ui.available_width())
                .truncate()
                .selected_text(
                    self.selected
                        .as_deref()
                        .unwrap_or(tr("Select a file", "Выберите файл")),
                )
                .show_ui(ui, |ui| {
                    for (name, data) in config.files.iter() {
                        let same = self.selected.as_deref() == Some(name.as_str());
                        if ui
                            .selectable_label(
                                same,
                                format!("{} · {} {}", name.as_str(), data.len(), tr("B", "Б")),
                            )
                            .clicked()
                        {
                            self.selected = Some(name.as_str().into());
                            self.pending_remove = None;
                            self.problem = None;
                        }
                    }
                });
            if let Some((name, data)) = self
                .selected
                .as_deref()
                .and_then(FileName::parse)
                .and_then(|name| config.files.get(name).map(|data| (name, data)))
            {
                ui.add(egui::Label::new(egui::RichText::new(name.as_str()).strong()).wrap());
                ui.label(format!(
                    "{} {} · {}",
                    data.len(),
                    tr("bytes", "байт"),
                    if std::str::from_utf8(data).is_ok() {
                        "UTF-8"
                    } else {
                        tr("binary", "двоичный файл")
                    }
                ));
                if let Ok(text) = std::str::from_utf8(data) {
                    egui::ScrollArea::vertical()
                        .id_salt(("tftp-preview", id.get()))
                        .max_height(80.0)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(egui::RichText::new(text).monospace()).wrap());
                        });
                }
                if let Some((pending, revision)) = self
                    .pending_remove
                    .as_ref()
                    .filter(|(pending, _)| pending == name.as_str())
                    .cloned()
                {
                    ui.label(tr(
                        "Remove this file from the running configuration?",
                        "Удалить этот файл из текущей конфигурации?",
                    ));
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .button(tr("Confirm removal", "Подтвердить удаление"))
                            .clicked()
                        {
                            confirmed = Some((pending, revision));
                        }
                        if ui.button(tr("Cancel", "Отмена")).clicked() {
                            self.pending_remove = None;
                        }
                    });
                } else if ui
                    .button(tr("Remove selected file…", "Удалить выбранный файл…"))
                    .clicked()
                {
                    self.pending_remove = Some((name.as_str().into(), workspace.revision));
                }
            } else {
                self.selected = None;
                self.pending_remove = None;
            }
        } else {
            self.selected = None;
            self.pending_remove = None;
            ui.label(tr("No files yet.", "Файлов пока нет."));
        }
        if let Some((name, revision)) = confirmed {
            self.pending_remove = None;
            self.problem = Self::remove(workspace, id, revision, &name).err();
            if self.problem.is_none() {
                self.selected = None;
            }
        }

        ui.separator();
        ui.strong(tr(
            "Add a virtual text file",
            "Добавить виртуальный текстовый файл",
        ));
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.name)
                    .hint_text(tr("File name, e.g. lab.cfg", "Имя файла, например lab.cfg"))
                    .desired_width(ui.available_width())
                    .char_limit(MAX_NAME_BYTES),
            )
            .changed()
        {
            self.problem = None;
        }
        if ui
            .add(
                egui::TextEdit::multiline(&mut self.body)
                    .hint_text(tr("File contents (UTF-8)", "Содержимое файла (UTF-8)"))
                    .desired_rows(3)
                    .desired_width(ui.available_width())
                    .char_limit(MAX_FILE_BYTES),
            )
            .changed()
        {
            self.problem = None;
        }
        ui.label(format!(
            "{} / {} {}",
            self.body.len(),
            MAX_FILE_BYTES,
            tr("bytes", "байт")
        ));
        if ui.button(tr("Add file", "Добавить файл")).clicked() {
            self.problem = self.add(workspace, id, workspace.revision).err();
            if self.problem.is_none() {
                self.selected = Some(std::mem::take(&mut self.name));
                self.body.clear();
                self.pending_remove = None;
            }
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile};

    fn setup() -> (Workspace, NodeId) {
        let mut workspace = Workspace::new();
        let Applied::NodeAdded(id) = workspace
            .topology
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Files".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        (workspace, id)
    }

    #[test]
    fn editor_writes_only_running_state_and_rejects_bad_names_duplicates_and_stale_removal() {
        let (mut workspace, id) = setup();
        let mut editor = ServerEditor {
            name: "../lab.cfg".into(),
            body: "Сеть".into(),
            ..Default::default()
        };
        let initial = workspace.revision;
        assert_eq!(editor.add(&mut workspace, id, initial), Err(Problem::Name));
        assert_eq!(workspace.revision, initial);
        editor.name = "lab.cfg".into();
        editor.add(&mut workspace, id, initial).unwrap();
        let current = workspace.revision;
        assert_ne!(current, initial);
        let config = workspace.topology.tftp_config(id, false).unwrap();
        assert!(!config.enabled && !config.allow_writes);
        assert!(workspace.topology.tftp_config(id, true).is_none());
        assert_eq!(
            config.files.get(FileName::parse("lab.cfg").unwrap()),
            Some("Сеть".as_bytes())
        );
        assert_eq!(
            editor.add(&mut workspace, id, current),
            Err(Problem::File(FileError::AlreadyExists))
        );
        assert_eq!(
            ServerEditor::remove(&mut workspace, id, initial, "lab.cfg"),
            Err(Problem::Stale)
        );
        assert_eq!(workspace.revision, current);
        ServerEditor::remove(&mut workspace, id, current, "lab.cfg").unwrap();
        assert!(workspace.history(false));
        assert!(
            workspace
                .topology
                .tftp_config(id, false)
                .unwrap()
                .files
                .get(FileName::parse("lab.cfg").unwrap())
                .is_some()
        );
        assert!(workspace.history(false));
        assert!(!workspace.topology.has_tftp_settings());
    }

    #[test]
    fn narrow_english_and_russian_forms_do_not_mutate_configuration_when_rendered() {
        let (mut workspace, id) = setup();
        let mut editor = ServerEditor::default();
        let context = egui::Context::default();
        for filled in [false, true] {
            if filled {
                editor.name = "x".repeat(MAX_NAME_BYTES);
                editor.body = "y".repeat(1024);
                let current = workspace.revision;
                editor.add(&mut workspace, id, current).unwrap();
                editor.selected = Some(editor.name.clone());
                editor.pending_remove = Some((editor.name.clone(), workspace.revision));
                editor.name.clear();
                editor.body.clear();
            }
            let before = workspace.topology.clone();
            let revision = workspace.revision;
            for locale in [Locale::Ru, Locale::En] {
                let frame = context.run(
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
                assert!(!frame.shapes.is_empty());
                assert_eq!(workspace.topology, before);
                assert_eq!(workspace.revision, revision);
                assert_eq!(workspace.dirty, filled);
            }
        }
    }
}
