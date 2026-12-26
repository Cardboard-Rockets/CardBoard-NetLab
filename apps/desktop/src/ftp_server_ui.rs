use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Error as TopologyError,
    ftp::{Config, FileError, FileName, MAX_FILE_BYTES, MAX_FILES},
    tftp::MAX_NAME_BYTES,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Name,
    File(FileError),
    Missing,
    Quota,
    Stale,
    Server,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |a, b| label(locale, a, b);
        match self {
            Self::Name => tr(
                "Start with an ASCII letter or digit. Use only letters, digits, dot, dash or underscore.",
                "Начните с латинской буквы или цифры. Допустимы точка, дефис и подчёркивание.",
            ),
            Self::File(FileError::AlreadyExists) => tr(
                "This file already exists. Use a different name.",
                "Этот файл уже есть. Укажите другое имя.",
            ),
            Self::File(FileError::TooLarge) => tr(
                "The file exceeds 1,024 bytes.",
                "Файл превышает 1 024 байта.",
            ),
            Self::File(FileError::StorageFull) => tr(
                "The FTP root holds up to eight files.",
                "В хранилище FTP помещается до восьми файлов.",
            ),
            Self::Missing => tr("This file is no longer present.", "Этого файла больше нет."),
            Self::Quota => tr(
                "The project FTP storage is full, including startup copies.",
                "Хранилище FTP проекта заполнено с учётом стартовых копий.",
            ),
            Self::Stale => tr(
                "The project changed. Review the current files and try again.",
                "Проект изменился. Проверьте текущие файлы и повторите действие.",
            ),
            Self::Server => tr(
                "FTP is available on servers only.",
                "FTP доступен только на сервере.",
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
    let old = workspace.topology.ftp_config(id, false);
    let mut next = old.cloned().unwrap_or_default();
    change(&mut next)?;
    if old.map_or(next == Config::default(), |old| old == &next) {
        return Ok(());
    }
    let before = workspace.topology.clone();
    workspace
        .gui_console()
        .cli_set_running_ftp_config(id, Some(next))
        .map_err(|why| match why {
            TopologyError::FtpProjectStorageFull => Problem::Quota,
            _ => Problem::Server,
        })?;
    workspace.record_history(before);
    Ok(())
}

#[derive(Default)]
pub(crate) struct Editor {
    name: String,
    body: String,
    selected: Option<String>,
    pending_remove: Option<(String, u64)>,
    problem: Option<Problem>,
}

pub(crate) fn preview(ui: &mut egui::Ui, id: NodeId, locale: Locale, bytes: &[u8]) {
    let tr = |a, b| label(locale, a, b);
    ui.label(format!("{} {}", bytes.len(), tr("bytes", "байт")));
    if bytes.is_empty() {
        ui.label(tr("Empty file", "Пустой файл"));
    } else {
        let text = std::str::from_utf8(bytes).ok().filter(|text| {
            !text
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        });
        egui::ScrollArea::vertical()
            .id_salt(("ftp-preview", id.get()))
            .max_height(90.0)
            .show(ui, |ui| {
                if let Some(text) = text {
                    ui.add(egui::Label::new(egui::RichText::new(text).monospace()).wrap());
                } else {
                    ui.label(tr(
                        "Binary preview in hexadecimal",
                        "Двоичные данные, шестнадцатеричный вид",
                    ));
                    for row in bytes.chunks(8) {
                        let hex = row
                            .iter()
                            .map(|byte| format!("{byte:02X}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        ui.monospace(hex);
                    }
                }
            });
    }
}

impl Editor {
    fn add(&self, workspace: &mut Workspace, id: NodeId, rev: u64) -> Result<(), Problem> {
        let name = FileName::parse(&self.name).ok_or(Problem::Name)?;
        update(workspace, id, rev, |config| {
            config
                .files
                .insert(name, self.body.as_bytes().to_vec())
                .map_err(Problem::File)
        })
    }

    fn remove(workspace: &mut Workspace, id: NodeId, rev: u64, name: &str) -> Result<(), Problem> {
        let name = FileName::parse(name).ok_or(Problem::Name)?;
        update(workspace, id, rev, |config| {
            config
                .files
                .remove(name)
                .map(|_| ())
                .ok_or(Problem::Missing)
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
            .ftp_config(id, false)
            .map(|config| (config.enabled, config.allow_reader, config.allow_writer))
            .unwrap_or_default();
        let initial = flags;

        ui.heading(tr("FTP service", "Служба FTP"));
        ui.label(tr(
            "Files and roles belong to this project only. Never enter real passwords.",
            "Файлы и роли действуют только в этом проекте. Не вводите настоящие пароли.",
        ));
        ui.checkbox(&mut flags.0, tr("Enable FTP", "Включить FTP"));
        ui.add_enabled_ui(flags.0, |ui| {
            ui.checkbox(
                &mut flags.1,
                tr("Reader: download only", "Читатель: только скачивание"),
            );
            ui.checkbox(
                &mut flags.2,
                tr(
                    "Writer: upload and download",
                    "Автор: загрузка и скачивание",
                ),
            );
        });
        if flags != initial {
            self.problem = update(workspace, id, workspace.revision, |config| {
                (config.enabled, config.allow_reader, config.allow_writer) = flags;
                Ok(())
            })
            .err();
        }

        ui.separator();
        let config = workspace.topology.ftp_config(id, false);
        let count = config.map_or(0, |config| config.files.iter().count());
        ui.strong(format!(
            "{} ({count}/{MAX_FILES})",
            tr("Virtual files", "Виртуальные файлы")
        ));
        let mut confirm = None;
        if let Some(config) = config.filter(|_| count != 0) {
            egui::ComboBox::from_id_salt(("ftp-file", id.get()))
                .width(ui.available_width())
                .truncate()
                .selected_text(
                    self.selected
                        .as_deref()
                        .unwrap_or(tr("Select a file", "Выберите файл")),
                )
                .show_ui(ui, |ui| {
                    for (name, data) in config.files.iter() {
                        let title = format!("{} · {} {}", name.as_str(), data.len(), tr("B", "Б"));
                        let selected = self.selected.as_deref() == Some(name.as_str());
                        if ui
                            .add(egui::Button::selectable(selected, title).wrap())
                            .clicked()
                        {
                            self.selected = Some(name.as_str().to_owned());
                            self.pending_remove = None;
                            self.problem = None;
                        }
                    }
                });
            let file = self
                .selected
                .as_deref()
                .and_then(FileName::parse)
                .and_then(|name| config.files.get(name).map(|bytes| (name, bytes)));
            if let Some((name, bytes)) = file {
                preview(ui, id, locale, bytes);
                if let Some(pending) = self.pending_remove.clone() {
                    ui.label(tr("Remove the selected file?", "Удалить выбранный файл?"));
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .button(tr("Confirm removal", "Подтвердить удаление"))
                            .clicked()
                        {
                            confirm = Some(pending);
                        }
                        if ui.button(tr("Cancel", "Отмена")).clicked() {
                            self.pending_remove = None;
                        }
                    });
                } else if ui.button(tr("Remove file…", "Удалить файл…")).clicked() {
                    self.pending_remove = Some((name.as_str().to_owned(), workspace.revision));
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
        if let Some((name, rev)) = confirm {
            self.pending_remove = None;
            self.problem = Self::remove(workspace, id, rev, &name).err();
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
                    .hint_text(tr("File name, e.g. lab.txt", "Имя файла, например lab.txt"))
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
                    .desired_width(ui.available_width())
                    .desired_rows(3)
                    .char_limit(MAX_FILE_BYTES),
            )
            .changed()
        {
            self.problem = None;
        }
        ui.label(format!(
            "{} / {MAX_FILE_BYTES} {}",
            self.body.len(),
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
    fn updates_are_revision_checked_undoable_and_keep_startup_unchanged() {
        let (mut workspace, id) = setup();
        let initial = workspace.revision;
        update(&mut workspace, id, initial, |config| {
            config.enabled = true;
            config.allow_reader = true;
            Ok(())
        })
        .unwrap();
        let mut editor = Editor {
            name: "../lab.txt".to_owned(),
            body: "Сеть".to_owned(),
            ..Editor::default()
        };
        let roles = workspace.revision;
        assert_eq!(editor.add(&mut workspace, id, roles), Err(Problem::Name));
        editor.name = "lab.txt".to_owned();
        editor.add(&mut workspace, id, roles).unwrap();
        let current = workspace.revision;
        assert_eq!(
            editor.add(&mut workspace, id, current),
            Err(Problem::File(FileError::AlreadyExists))
        );
        assert_eq!(
            Editor::remove(&mut workspace, id, roles, "lab.txt"),
            Err(Problem::Stale)
        );
        assert_eq!(workspace.revision, current);
        assert!(workspace.topology.ftp_config(id, true).is_none());
        assert!(workspace.topology.tftp_config(id, false).is_none());
        assert!(workspace.history(false));
        let config = workspace.topology.ftp_config(id, false).unwrap();
        assert!(config.enabled && config.allow_reader && !config.allow_writer);
        assert_eq!(config.files.iter().count(), 0);
        assert!(workspace.history(false));
        assert!(workspace.topology.ftp_config(id, false).is_none());
    }

    #[test]
    fn narrow_ru_and_en_binary_preview_does_not_change_project() {
        let (mut workspace, id) = setup();
        let mut editor = Editor::default();
        for filled in [false, true] {
            if filled {
                let name = "x".repeat(MAX_NAME_BYTES);
                let mut config = Config::default();
                config
                    .files
                    .insert(FileName::parse(&name).unwrap(), vec![0x80; MAX_FILE_BYTES])
                    .unwrap();
                workspace
                    .topology
                    .set_running_ftp_config(id, Some(config))
                    .unwrap();
                editor.selected = Some(name.clone());
                editor.pending_remove = Some((name, workspace.revision));
            }
            let before = workspace.topology.clone();
            let revision = workspace.revision;
            let context = egui::Context::default();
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
                        egui::CentralPanel::default()
                            .show(ctx, |ui| {
                                editor.show(ui, &mut workspace, id, locale);
                                assert!(ui.min_rect().right() <= 268.0);
                            })
                            .inner
                    },
                );
                assert!(!frame.shapes.is_empty());
                assert_eq!(workspace.topology, before);
                assert_eq!(workspace.revision, revision);
                assert!(!workspace.dirty);
            }
        }
    }
}
