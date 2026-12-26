use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::mail::{Alias, Config, MAX_MAILBOXES};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Address(usize),
    Duplicate(usize),
    TooMany,
    Missing,
    Stale,
    Server,
}

impl Problem {
    fn text(self, locale: Locale) -> String {
        let tr = |a, b| label(locale, a, b);
        match self {
            Self::Address(row) => format!(
                "{} {row}: {}",
                tr("Line", "Строка"),
                tr(
                    "use a lab address such as student@mail.example.",
                    "введите учебный адрес, например student@mail.example.",
                )
            ),
            Self::Duplicate(row) => format!(
                "{} {row}: {}",
                tr("Line", "Строка"),
                tr(
                    "this address is already listed.",
                    "этот адрес уже есть в списке."
                )
            ),
            Self::TooMany => tr(
                "Add up to eight mailboxes.",
                "Можно добавить не более восьми ящиков.",
            )
            .into(),
            Self::Missing => tr(
                "Add a mailbox before enabling mail.",
                "Добавьте хотя бы один ящик перед включением почты.",
            )
            .into(),
            Self::Stale => tr(
                "The project changed. Reload the current settings before applying.",
                "Проект изменился. Загрузите текущие настройки перед применением.",
            )
            .into(),
            Self::Server => tr("Select a Server device.", "Выберите устройство «Сервер».").into(),
        }
    }
}

#[derive(Default, Eq, PartialEq)]
struct Draft {
    smtp: bool,
    pop3: bool,
    lines: String,
}

impl Draft {
    fn read(value: Option<&Config>) -> Self {
        value.map_or_else(Self::default, |value| Self {
            smtp: value.smtp_enabled(),
            pop3: value.pop3_enabled(),
            lines: value
                .aliases()
                .map(Alias::address)
                .collect::<Vec<_>>()
                .join("\n"),
        })
    }

    fn validate(&self) -> Result<Option<Config>, Problem> {
        let mut unique = BTreeSet::new();
        for (i, row) in self.lines.lines().enumerate() {
            let row = row.trim();
            if row.is_empty() {
                continue;
            }
            let alias = Alias::parse(row).ok_or(Problem::Address(i + 1))?;
            if !unique.insert(alias) {
                return Err(Problem::Duplicate(i + 1));
            }
            if unique.len() > MAX_MAILBOXES {
                return Err(Problem::TooMany);
            }
        }
        if unique.is_empty() {
            return if self.smtp || self.pop3 {
                Err(Problem::Missing)
            } else {
                Ok(None)
            };
        }
        Config::new(self.smtp, self.pop3, unique.into_iter().map(Alias::address))
            .map(Some)
            .ok_or(Problem::Missing)
    }
}

fn apply(
    workspace: &mut Workspace,
    id: NodeId,
    revision: u64,
    next: Option<Config>,
) -> Result<(), Problem> {
    if workspace.revision != revision {
        return Err(Problem::Stale);
    }
    if !workspace
        .topology
        .node(id)
        .is_some_and(|n| n.profile == netlab_topology::Profile::Server)
    {
        return Err(Problem::Server);
    }
    if workspace.topology.mail_config(id, false) == next.as_ref() {
        return Ok(());
    }
    let before = workspace.topology.clone();
    workspace
        .gui_console()
        .cli_set_running_mail_config(id, next)
        .map_err(|_| Problem::Server)?;
    workspace.record_history(before);
    Ok(())
}

#[derive(Default)]
pub(crate) struct Editor {
    revision: Option<u64>,
    base: Draft,
    draft: Draft,
    error: Option<Problem>,
}

impl Editor {
    fn reload(&mut self, workspace: &Workspace, id: NodeId) {
        let config = workspace.topology.mail_config(id, false);
        self.base = Draft::read(config);
        self.draft = Draft::read(config);
        self.revision = Some(workspace.revision);
        self.error = None;
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        if self.revision.is_none()
            || (self.draft == self.base && self.revision != Some(workspace.revision))
        {
            self.reload(workspace, id);
        }
        egui::ScrollArea::vertical()
            .id_salt("mail-server-settings")
            .show(ui, |ui| {
                ui.heading(tr("Lab mail", "Учебная почта"));
                ui.label(tr(
                    "Mail stays inside this simulation. Messages are not saved to the project.",
                    "Почта работает только в симуляции. Письма в проект не сохраняются.",
                ));
                ui.checkbox(
                    &mut self.draft.smtp,
                    tr("Enable SMTP sending", "Разрешить отправку SMTP"),
                );
                ui.checkbox(
                    &mut self.draft.pop3,
                    tr("Enable POP3 reading", "Разрешить чтение POP3"),
                );
                ui.label(tr(
                    "One lab address per line",
                    "Один учебный адрес на строку",
                ));
                ui.add(
                    egui::TextEdit::multiline(&mut self.draft.lines)
                        .desired_rows(4)
                        .desired_width(ui.available_width())
                        .char_limit(8 * 40)
                        .hint_text("student@mail.example"),
                );
                let parsed = self.draft.validate();
                let stale = self.revision != Some(workspace.revision);
                let can_apply = !stale && parsed.is_ok() && self.draft != self.base;
                let warn = if stale {
                    Some(Problem::Stale)
                } else {
                    parsed.as_ref().err().copied().or(self.error)
                };
                if let Some(warn) = warn {
                    ui.colored_label(ui.visuals().error_fg_color, warn.text(locale));
                }
                if can_apply {
                    ui.label(tr(
                        "Changing mail settings clears this server's inboxes.",
                        "Изменение настроек почты очищает ящики этого сервера.",
                    ));
                }
                ui.horizontal_wrapped(|ui| {
                    let click = ui
                        .add_enabled(can_apply, egui::Button::new(tr("Apply", "Применить")))
                        .clicked();
                    if click && let (Some(revision), Ok(next)) = (self.revision, parsed) {
                        match apply(workspace, id, revision, next) {
                            Ok(()) => self.reload(workspace, id),
                            Err(error) => self.error = Some(error),
                        }
                    }
                    if ui
                        .add_enabled(
                            self.draft != self.base || stale,
                            egui::Button::new(tr("Reload settings", "Загрузить настройки")),
                        )
                        .clicked()
                    {
                        self.reload(workspace, id);
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile};

    fn fixture() -> (Workspace, NodeId) {
        let mut ws = Workspace::new();
        let Applied::NodeAdded(id) = ws
            .topology
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Mail lab".into(),
                position: Position { x: 100, y: 120 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        (ws, id)
    }

    #[test]
    fn settings_guard_rejects_bad_fields_keeps_startup_and_undoes_one_edit() {
        let (mut ws, id) = fixture();
        let mut form = Draft {
            smtp: true,
            ..Draft::default()
        };
        assert_eq!(form.validate(), Err(Problem::Missing));
        form.lines = "a@mail.example\nwrong@external.example".into();
        assert_eq!(form.validate(), Err(Problem::Address(2)));
        form.lines = "a@mail.example\n\na@mail.example".into();
        assert_eq!(form.validate(), Err(Problem::Duplicate(3)));
        form.lines = (0..9)
            .map(|i| format!("lab{i}@mail.example"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(form.validate(), Err(Problem::TooMany));
        form.lines = "a@mail.example\nb@mail.example".into();
        let rev = ws.revision;
        let next = form.validate().unwrap();
        apply(&mut ws, id, rev, next.clone()).unwrap();
        assert_eq!(ws.topology.mail_config(id, false), next.as_ref());
        assert_eq!(ws.topology.mail_config(id, true), None);
        assert_eq!(ws.undo.len(), 1);
        assert_eq!(apply(&mut ws, id, rev, None), Err(Problem::Stale));
        assert_eq!(ws.topology.mail_config(id, false), next.as_ref());
        let rev = ws.revision;
        apply(&mut ws, id, rev, next).unwrap();
        assert_eq!(ws.undo.len(), 1);
        assert!(ws.history(false));
        assert!(ws.topology.mail_config(id, false).is_none());
    }

    #[test]
    fn bilingual_server_form_fits_a_narrow_window() {
        for locale in [Locale::Ru, Locale::En] {
            let (mut ws, id) = fixture();
            let mut editor = Editor::default();
            let ctx = egui::Context::default();
            let _output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 360.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &mut ws, id, locale);
                        assert!(ui.min_rect().width() <= 268.0);
                    });
                },
            );
            assert!(ws.topology.mail_config(id, false).is_none());
            assert!(ws.undo.is_empty());
        }
    }
}
