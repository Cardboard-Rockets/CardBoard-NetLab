use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_topology::tftp::MAX_NAME_BYTES;
use netlab_topology::vfs::{Error, FileName, MAX_FILE_BYTES, Role, Write};

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod exchange;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    InvalidName,
    Binary,
    Stale,
    File(Error),
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    HostRead,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    HostWrite,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    HostExists,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            Self::HostRead => tr(
                "Could not read the selected regular file.",
                "Не удалось прочитать выбранный обычный файл.",
            ),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            Self::HostWrite => tr(
                "Could not save to the selected location.",
                "Не удалось сохранить файл в выбранное место.",
            ),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            Self::HostExists => tr(
                "That file already exists on this computer. Choose a new name.",
                "На этом компьютере уже есть файл с таким именем. Укажите новое имя.",
            ),
            Self::InvalidName => tr(
                "Use Latin letters, digits, dots, hyphens or underscores. Start with a letter or digit.",
                "Используйте латиницу, цифры, точки, дефисы или подчёркивания. Начните с буквы или цифры.",
            ),
            Self::Binary => tr(
                "This is a binary file and cannot be edited as text.",
                "Это двоичный файл. Редактировать его как текст нельзя.",
            ),
            Self::Stale => tr(
                "The project changed. Reopen the file before editing or deleting it.",
                "Проект изменился. Откройте файл заново перед правкой или удалением.",
            ),
            Self::File(Error::Permission) => tr(
                "This role cannot perform that action.",
                "У этой роли нет прав на это действие.",
            ),
            Self::File(Error::NotFound) => tr("This file no longer exists.", "Файла больше нет."),
            Self::File(Error::AlreadyExists) => tr(
                "A file with that name already exists.",
                "Файл с таким именем уже существует.",
            ),
            Self::File(Error::FileTooLarge) => tr(
                "A file can use up to 4 KiB.",
                "Файл может занимать не больше 4 КиБ.",
            ),
            Self::File(Error::Quota) => tr(
                "This device's file storage is full.",
                "Хранилище устройства заполнено.",
            ),
            Self::File(Error::ProjectQuota) => tr(
                "This project's file storage is full.",
                "Хранилище проекта заполнено.",
            ),
            Self::File(Error::UnsupportedDevice) => tr(
                "This device has no file storage.",
                "У этого устройства нет файлового хранилища.",
            ),
        }
    }
}
impl From<Error> for Problem {
    fn from(value: Error) -> Self {
        Self::File(value)
    }
}

struct OpenFile {
    name: String,
    body: Option<String>,
    saved_body: Option<String>,
    revision: u64,
}

pub(crate) struct Editor {
    role: Role,
    draft_name: Option<String>,
    open: Option<OpenFile>,
    confirm_delete: bool,
    problem: Option<Problem>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            role: Role::Reader,
            draft_name: None,
            open: None,
            confirm_delete: false,
            problem: None,
        }
    }
}

impl Editor {
    fn set_role(&mut self, role: Role) {
        if self.role != role {
            *self = Self {
                role,
                ..Default::default()
            };
        }
    }

    fn open(&mut self, workspace: &Workspace, id: NodeId, name: &str) -> Result<(), Problem> {
        let name = FileName::parse(name).ok_or(Problem::InvalidName)?;
        let bytes = workspace.topology.read_device_file(id, self.role, name)?;
        let body = std::str::from_utf8(bytes)
            .ok()
            .filter(|s| {
                !s.chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t' | '\r'))
            })
            .map(str::to_owned);
        self.open = Some(OpenFile {
            name: name.as_str().to_owned(),
            saved_body: body.clone(),
            body,
            revision: workspace.revision,
        });
        self.draft_name = None;
        self.confirm_delete = false;
        Ok(())
    }

    fn create(&mut self, workspace: &mut Workspace, id: NodeId) -> Result<(), Problem> {
        let name = self
            .draft_name
            .as_deref()
            .and_then(FileName::parse)
            .ok_or(Problem::InvalidName)?;
        let before = workspace.topology.clone();
        workspace
            .topology
            .write_device_file(id, self.role, name, Write::Create, Vec::new())?;
        workspace.record_history(before);
        let name = name.as_str().to_owned();
        self.open(workspace, id, &name)
    }

    fn save(&mut self, workspace: &mut Workspace, id: NodeId) -> Result<(), Problem> {
        let opened = self.open.as_mut().ok_or(Problem::Stale)?;
        if workspace.revision != opened.revision {
            return Err(Problem::Stale);
        }
        if self.role != Role::Editor {
            return Err(Error::Permission.into());
        }
        let body = opened.body.as_deref().ok_or(Problem::Binary)?;
        let name = FileName::parse(&opened.name).ok_or(Problem::InvalidName)?;
        if workspace.topology.read_device_file(id, self.role, name)? == body.as_bytes() {
            return Ok(());
        }
        let before = workspace.topology.clone();
        workspace.topology.write_device_file(
            id,
            self.role,
            name,
            Write::Replace,
            body.as_bytes().to_vec(),
        )?;
        workspace.record_history(before);
        opened.revision = workspace.revision;
        opened.saved_body.clone_from(&opened.body);
        Ok(())
    }

    fn delete(&mut self, workspace: &mut Workspace, id: NodeId) -> Result<(), Problem> {
        let opened = self.open.as_ref().ok_or(Problem::Stale)?;
        if !self.confirm_delete || workspace.revision != opened.revision {
            return Err(Problem::Stale);
        }
        let name = FileName::parse(&opened.name).ok_or(Problem::InvalidName)?;
        let before = workspace.topology.clone();
        workspace.topology.remove_device_file(id, self.role, name)?;
        workspace.record_history(before);
        self.open = None;
        self.confirm_delete = false;
        Ok(())
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let mut role = self.role;
        let unsaved = self
            .open
            .as_ref()
            .is_some_and(|file| file.body != file.saved_body);
        ui.heading(tr("File Manager", "Файлы устройства"));
        ui.label(tr(
            "The role applies only to this virtual device window.",
            "Роль действует только в окне виртуального устройства.",
        ));
        ui.add_enabled_ui(!unsaved, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut role, Role::Guest, tr("Guest", "Гость"));
                ui.selectable_value(&mut role, Role::Reader, tr("Reader", "Чтение"));
                ui.selectable_value(&mut role, Role::Editor, tr("Editor", "Редактор"));
            });
        });
        self.set_role(role);
        let listed = workspace.topology.device_files(id, self.role).map(|list| {
            list.map(|(name, size)| (name.to_owned(), size))
                .collect::<Vec<_>>()
        });
        let files = match listed {
            Ok(files) => files,
            Err(error) => {
                ui.label(Problem::from(error).text(locale));
                return;
            }
        };
        let mut selected = None;
        if files.is_empty() {
            ui.label(tr("No files on this device.", "На устройстве нет файлов."));
        }
        for (name, size) in files {
            let active = self.open.as_ref().is_some_and(|file| file.name == name);
            let caption = format!("{name} · {size} {}", tr("B", "Б"));
            if ui
                .add_enabled(!unsaved, egui::Button::new(caption).selected(active).wrap())
                .clicked()
            {
                selected = Some(name);
            }
        }
        if let Some(name) = selected {
            self.problem = self.open(workspace, id, &name).err();
        }

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if !unsaved && !self.confirm_delete && self.draft_name.is_none() {
            let revision = workspace.revision;
            ui.horizontal_wrapped(|ui| {
                if role == Role::Editor
                    && ui
                        .button(tr("Import from computer…", "Импорт с компьютера…"))
                        .clicked()
                {
                    let path = rfd::FileDialog::new()
                        .set_title(tr(
                            "Select one file, up to 4 KiB",
                            "Выберите один файл до 4 КиБ",
                        ))
                        .pick_file();
                    match exchange::import(workspace, id, role, revision, path.as_deref()) {
                        Ok(Some(name)) => self.problem = self.open(workspace, id, &name).err(),
                        Ok(None) => {}
                        Err(problem) => self.problem = Some(problem),
                    }
                }
                if let Some(opened) = &self.open
                    && opened.revision == workspace.revision
                    && ui
                        .button(tr("Export to computer…", "Экспорт на компьютер…"))
                        .clicked()
                {
                    let path = rfd::FileDialog::new()
                        .set_file_name(&opened.name)
                        .set_title(tr(
                            "Save to a new file on your computer",
                            "Сохранить на компьютер в новый файл",
                        ))
                        .save_file();
                    match exchange::export(
                        workspace,
                        id,
                        role,
                        opened.revision,
                        &opened.name,
                        path.as_deref(),
                    ) {
                        Ok(true) => self.problem = None,
                        Ok(false) => {}
                        Err(problem) => self.problem = Some(problem),
                    }
                }
            });
        }

        if role == Role::Editor && !unsaved {
            if let Some(name) = &mut self.draft_name {
                ui.label(tr("New filename", "Имя нового файла"));
                ui.add(
                    egui::TextEdit::singleline(name)
                        .char_limit(MAX_NAME_BYTES)
                        .desired_width(ui.available_width()),
                );
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(tr("Create empty file", "Создать пустой файл"))
                        .clicked()
                    {
                        self.problem = self.create(workspace, id).err();
                    }
                    if ui.button(tr("Cancel", "Отмена")).clicked() {
                        self.draft_name = None;
                        self.problem = None;
                    }
                });
            } else if ui
                .button(tr("New text file…", "Новый текстовый файл…"))
                .clicked()
            {
                self.draft_name = Some(String::new());
                self.confirm_delete = false;
                self.problem = None;
            }
        }

        let mut save = false;
        let mut reload = None;
        let mut discard = false;
        if let Some(opened) = &mut self.open {
            ui.separator();
            ui.heading(tr("Text Editor", "Текстовый редактор"));
            ui.label(&opened.name);
            let current = workspace.revision == opened.revision;
            if !current {
                ui.label(Problem::Stale.text(locale));
                if !unsaved && ui.button(tr("Reopen file", "Открыть заново")).clicked()
                {
                    reload = Some(opened.name.clone());
                }
            } else if let Some(body) = &mut opened.body {
                ui.add(
                    egui::TextEdit::multiline(body)
                        .desired_width(ui.available_width())
                        .desired_rows(5)
                        .char_limit(MAX_FILE_BYTES)
                        .interactive(role == Role::Editor),
                );
                ui.label(format!(
                    "{} / {} {}",
                    body.len(),
                    MAX_FILE_BYTES,
                    tr("bytes", "байт")
                ));
                if role == Role::Editor {
                    save = ui
                        .add_enabled(
                            body.len() <= MAX_FILE_BYTES,
                            egui::Button::new(tr("Save text", "Сохранить текст")),
                        )
                        .clicked();
                }
            } else {
                ui.label(Problem::Binary.text(locale));
            }
            let has_edits = opened.body != opened.saved_body;
            if has_edits {
                ui.label(tr(
                    "Save or discard your changes before opening another file.",
                    "Сохраните или отмените правки, прежде чем открыть другой файл.",
                ));
                discard = ui.button(tr("Discard edits", "Отменить правки")).clicked();
            }
            if role == Role::Editor && current && !has_edits {
                if self.confirm_delete {
                    ui.label(tr(
                        "Delete this file from the virtual device?",
                        "Удалить этот файл с виртуального устройства?",
                    ));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(tr("Delete file", "Удалить файл")).clicked() {
                            self.problem = self.delete(workspace, id).err();
                        }
                        if ui.button(tr("Keep file", "Оставить файл")).clicked() {
                            self.confirm_delete = false;
                        }
                    });
                } else if ui.button(tr("Delete…", "Удалить…")).clicked() {
                    self.confirm_delete = true;
                }
            }
        }
        if discard && let Some(opened) = self.open.as_mut() {
            opened.body.clone_from(&opened.saved_body);
            self.problem = None;
        }
        if let Some(name) = reload {
            self.problem = self.open(workspace, id, &name).err();
        } else if save {
            self.problem = self.save(workspace, id).err();
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    fn setup() -> (Workspace, NodeId) {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Pc));
        let id = workspace.topology.nodes().next().unwrap().0;
        (workspace, id)
    }

    #[test]
    fn explicit_write_is_undoable_and_stale_edits_cannot_replace_it() {
        let (mut workspace, id) = setup();
        let file = FileName::parse("lab.txt").unwrap();
        let mut editor = Editor {
            role: Role::Editor,
            draft_name: Some("lab.txt".into()),
            ..Default::default()
        };
        editor.create(&mut workspace, id).unwrap();
        let mut another = Editor {
            role: Role::Editor,
            ..Default::default()
        };
        another.open(&workspace, id, "lab.txt").unwrap();
        editor.open.as_mut().unwrap().body = Some("Сеть\n📝".into());
        let rev = workspace.revision;
        editor.save(&mut workspace, id).unwrap();
        assert_ne!(workspace.revision, rev);
        let rev = workspace.revision;
        editor.save(&mut workspace, id).unwrap();
        assert_eq!(workspace.revision, rev);
        assert_eq!(
            workspace
                .topology
                .read_device_file(id, Role::Reader, file)
                .unwrap(),
            "Сеть\n📝".as_bytes()
        );
        another.open.as_mut().unwrap().body = Some("old".into());
        assert_eq!(another.save(&mut workspace, id), Err(Problem::Stale));
        assert_eq!(editor.delete(&mut workspace, id), Err(Problem::Stale));
        assert!(workspace.history(false));
        assert_eq!(
            workspace
                .topology
                .read_device_file(id, Role::Reader, file)
                .unwrap(),
            &[] as &[u8]
        );
        editor.open(&workspace, id, "lab.txt").unwrap();
        editor.confirm_delete = true;
        editor.delete(&mut workspace, id).unwrap();
        assert_eq!(
            workspace.topology.read_device_file(id, Role::Reader, file),
            Err(Error::NotFound)
        );
        assert!(workspace.history(false));
        assert_eq!(
            workspace
                .topology
                .read_device_file(id, Role::Reader, file)
                .unwrap(),
            &[] as &[u8]
        );
    }

    #[test]
    fn guest_cannot_open_and_binary_preview_does_not_change_bytes() {
        let (mut workspace, id) = setup();
        let name = "m".repeat(MAX_NAME_BYTES);
        let file = FileName::parse(&name).unwrap();
        let bytes = vec![255, 0, 42];
        workspace
            .topology
            .write_device_file(id, Role::Editor, file, Write::Create, bytes.clone())
            .unwrap();
        let mut editor = Editor::default();
        editor.set_role(Role::Guest);
        assert_eq!(
            editor.open(&workspace, id, &name),
            Err(Error::Permission.into())
        );
        editor.set_role(Role::Editor);
        editor.open(&workspace, id, &name).unwrap();
        assert!(editor.open.as_ref().unwrap().body.is_none());
        assert_eq!(editor.save(&mut workspace, id), Err(Problem::Binary));
        let current = workspace.topology.clone();
        let revision = workspace.revision;
        for locale in [Locale::Ru, Locale::En] {
            let frame = egui::Context::default().run(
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
        }
        assert_eq!(workspace.topology, current);
        assert_eq!(workspace.revision, revision);
        editor.set_role(Role::Reader);
        assert!(editor.open.is_none());
        assert_eq!(
            workspace
                .topology
                .read_device_file(id, Role::Reader, file)
                .unwrap(),
            bytes
        );
    }
}
