use super::{Locale, NodeId, Workspace, egui, label};
use netlab_topology::{
    DnsName,
    dns::{AliasRecord, MAX_RR_TTL, Zone},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Owner,
    Target,
    Ttl,
    Exists,
    AddressConflict,
    Chain,
    Changed,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Owner => tr(
                "Enter a valid alias name.",
                "Введите корректное имя псевдонима.",
            ),
            Self::Target => tr(
                "Enter a valid target hostname.",
                "Введите корректное целевое имя.",
            ),
            Self::Ttl => tr(
                "TTL must be between 0 and 2147483647 seconds.",
                "TTL должен быть от 0 до 2147483647 секунд.",
            ),
            Self::Exists => tr(
                "This alias already exists. Use Edit.",
                "Псевдоним уже существует. Нажмите «Изменить».",
            ),
            Self::AddressConflict => tr(
                "An alias cannot use a name that already has another DNS record.",
                "Нельзя создать псевдоним для имени, у которого уже есть другая запись DNS.",
            ),
            Self::Chain => tr(
                "Use at most 256 records and eight links per alias chain. Loops are not allowed.",
                "Разрешено до 256 записей и восьми звеньев в цепочке. Циклы запрещены.",
            ),
            Self::Changed => tr(
                "The project changed. Reopen the form before editing.",
                "Проект изменился. Откройте форму заново.",
            ),
        }
    }
}

struct Draft {
    revision: u64,
    editing: Option<DnsName>,
    name: String,
    target: String,
    ttl: String,
}

impl Draft {
    fn new(revision: u64, editing: Option<(&DnsName, &AliasRecord)>) -> Self {
        let (editing, name, target, ttl) = match editing {
            Some((name, record)) => (
                Some(name.clone()),
                name.as_str().to_owned(),
                record.target.as_str().to_owned(),
                record.ttl.to_string(),
            ),
            None => (None, String::new(), String::new(), String::new()),
        };
        Self {
            revision,
            editing,
            name,
            target,
            ttl,
        }
    }

    fn save(&self, workspace: &mut Workspace, id: NodeId) -> Result<(), Problem> {
        if self.revision != workspace.revision {
            return Err(Problem::Changed);
        }
        let name = self
            .editing
            .clone()
            .or_else(|| DnsName::parse(self.name.trim()))
            .ok_or(Problem::Owner)?;
        let target = DnsName::parse(self.target.trim()).ok_or(Problem::Target)?;
        let ttl = match self.ttl.trim() {
            "" => 60,
            text => text
                .parse()
                .ok()
                .filter(|ttl| *ttl <= MAX_RR_TTL)
                .ok_or(Problem::Ttl)?,
        };
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .unwrap_or_default();
        match (self.editing.is_some(), config.zone.alias(&name).is_some()) {
            (false, true) => return Err(Problem::Exists),
            (true, false) => return Err(Problem::Changed),
            _ => {}
        }
        if config.zone.get(&name).is_some()
            || config.zone.ipv6(&name).is_some()
            || config.zone.has_extra_at(&name)
        {
            return Err(Problem::AddressConflict);
        }
        if !config.zone.put_alias(name, AliasRecord { target, ttl }) {
            return Err(Problem::Chain);
        }
        workspace
            .set_dns(id, config)
            .then_some(())
            .ok_or(Problem::Changed)
    }
}

#[derive(Default)]
pub(super) struct Editor {
    form: Option<Draft>,
    pending_remove: Option<(DnsName, u64)>,
    problem: Option<Problem>,
}

impl Editor {
    fn delete(
        workspace: &mut Workspace,
        id: NodeId,
        name: &DnsName,
        revision: u64,
    ) -> Result<(), Problem> {
        if revision != workspace.revision {
            return Err(Problem::Changed);
        }
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .ok_or(Problem::Changed)?;
        if config.zone.remove_alias(name).is_none() {
            return Err(Problem::Changed);
        }
        workspace
            .set_dns(id, config)
            .then_some(())
            .ok_or(Problem::Changed)
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        if self
            .form
            .as_ref()
            .is_some_and(|form| form.revision != workspace.revision)
            || self
                .pending_remove
                .as_ref()
                .is_some_and(|(_, revision)| *revision != workspace.revision)
        {
            self.form = None;
            self.pending_remove = None;
            self.problem = Some(Problem::Changed);
        }
        let mut save = false;
        let mut cancel = false;
        if let Some(form) = &mut self.form {
            if form.editing.is_some() {
                ui.label(egui::RichText::new(&form.name).strong());
            } else {
                let name = ui.label(tr("Hostname", "Имя узла"));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut form.name)
                            .char_limit(254)
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(name.id)
                    .changed()
                {
                    self.problem = None;
                }
            }
            let target = ui.label(tr("Target hostname", "Целевое имя"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut form.target)
                        .char_limit(254)
                        .desired_width(ui.available_width())
                        .hint_text("lab.example"),
                )
                .labelled_by(target.id)
                .changed()
            {
                self.problem = None;
            }
            let ttl = ui.label(tr(
                "TTL in seconds (default: 60)",
                "TTL в секундах (по умолчанию: 60)",
            ));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut form.ttl)
                        .char_limit(10)
                        .desired_width(95.0)
                        .hint_text("60"),
                )
                .labelled_by(ttl.id)
                .changed()
            {
                self.problem = None;
            }
            ui.horizontal_wrapped(|ui| {
                save = ui
                    .button(tr("Save CNAME record", "Сохранить запись CNAME"))
                    .clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
        } else if let Some((name, revision)) = &self.pending_remove {
            ui.label(tr("Remove this alias?", "Удалить этот псевдоним?"));
            ui.label(name.as_str());
            let mut confirm = false;
            ui.horizontal_wrapped(|ui| {
                confirm = ui
                    .button(tr("Remove CNAME record", "Удалить запись CNAME"))
                    .clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
            if confirm {
                self.problem = Self::delete(workspace, id, name, *revision).err();
                self.pending_remove = None;
            }
        } else {
            if ui
                .button(tr("Add CNAME record", "Добавить запись CNAME"))
                .clicked()
            {
                self.form = Some(Draft::new(workspace.revision, None));
                self.problem = None;
            }
            let zone = workspace
                .topology
                .dns_config(id, false)
                .map(|config| &config.zone);
            if zone.is_none_or(|zone| !zone.has_aliases()) {
                ui.weak(tr("No CNAME records yet.", "Записей CNAME пока нет."));
            }
            for (name, record) in zone.into_iter().flat_map(Zone::iter_aliases) {
                ui.separator();
                ui.label(egui::RichText::new(name.as_str()).strong());
                ui.label(record.target.as_str());
                ui.weak(format!("TTL {}", record.ttl));
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(tr("Edit", "Изменить")).clicked() {
                        self.form = Some(Draft::new(workspace.revision, Some((name, record))));
                        self.problem = None;
                    }
                    if ui.small_button(tr("Remove", "Удалить")).clicked() {
                        self.pending_remove = Some((name.clone(), workspace.revision));
                        self.problem = None;
                    }
                });
            }
        }

        if save && let Some(form) = &self.form {
            self.problem = form.save(workspace, id).err();
            if self.problem.is_none() {
                self.form = None;
            }
        }
        if cancel {
            *self = Self::default();
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, DnsConfig, DnsRecord, Position, Profile};
    use std::io::Cursor;

    fn setup() -> (Workspace, NodeId) {
        let mut workspace = Workspace::new();
        let Applied::NodeAdded(id) = workspace
            .topology
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Names".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        (workspace, id)
    }

    #[test]
    fn editor_rejects_overwrite_and_loops_and_preserves_startup_after_cnl_reopen() {
        let (mut workspace, id) = setup();
        let name = DnsName::parse("portal.example").unwrap();
        let target = DnsName::parse("lab.example").unwrap();
        let mut config = DnsConfig::default();
        assert!(config.zone.put(
            target.clone(),
            DnsRecord {
                address: "192.0.2.53".parse().unwrap(),
                ttl: 30
            }
        ));
        assert!(workspace.set_dns(id, config));
        let mut form = Draft::new(workspace.revision, None);
        form.name = "PORTAL.example.".into();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Target));
        form.target = "portal.example".into();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Chain));
        form.target = "lab.example".into();
        form.ttl = "2147483648".into();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Ttl));
        form.ttl.clear();
        form.save(&mut workspace, id).unwrap();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Changed));
        form.revision = workspace.revision;
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Exists));
        form.name = "lab.example".into();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::AddressConflict));

        workspace.topology.copy_running_to_startup(id).unwrap();
        let startup = workspace.topology.dns_config(id, true).unwrap().clone();
        let mut edit = Draft::new(
            workspace.revision,
            Some((&name, startup.zone.alias(&name).unwrap())),
        );
        edit.ttl = "90".into();
        edit.target = "new.example".into();
        edit.save(&mut workspace, id).unwrap();
        let bytes =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &workspace.topology).unwrap();
        let reopened = netlab_project_format::read_from(bytes).unwrap().project;
        let running = reopened.dns_config(id, false).unwrap();
        assert_eq!(running.zone.alias(&name).unwrap().ttl, 90);
        assert_eq!(
            running.zone.alias(&name).unwrap().target.as_str(),
            "new.example"
        );
        assert_eq!(running.zone.get(&target), startup.zone.get(&target));
        assert_eq!(reopened.dns_config(id, true), Some(&startup));

        assert_eq!(
            Editor::delete(&mut workspace, id, &name, edit.revision),
            Err(Problem::Changed)
        );
        let revision = workspace.revision;
        Editor::delete(&mut workspace, id, &name, revision).unwrap();
        assert!(
            workspace
                .topology
                .dns_config(id, false)
                .unwrap()
                .zone
                .alias(&name)
                .is_none()
        );
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dns_config(id, false), Some(running));
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dns_config(id, false), Some(&startup));
    }

    #[test]
    fn egui_dns_cname_panel_fits_both_languages_and_cancels_stale_draft() {
        let (mut workspace, id) = setup();
        let mut form = Draft::new(workspace.revision, None);
        let part = "a".repeat(63);
        form.name = format!("{part}.{part}.{part}.{}", "b".repeat(61));
        form.target = format!("{part}.{part}.{part}.{}", "c".repeat(61));
        let name = DnsName::parse(&form.name).unwrap();
        form.save(&mut workspace, id).unwrap();
        let ctx = egui::Context::default();
        let mut editor = Editor::default();
        for mode in 0..5 {
            match mode {
                1 => editor.form = Some(Draft::new(workspace.revision, None)),
                2 => {
                    let zone = &workspace.topology.dns_config(id, false).unwrap().zone;
                    editor.form = Some(Draft::new(
                        workspace.revision,
                        Some((&name, zone.alias(&name).unwrap())),
                    ));
                }
                3 => {
                    editor.form.as_mut().unwrap().revision = workspace.revision.wrapping_add(1);
                }
                4 => editor.pending_remove = Some((name.clone(), workspace.revision)),
                _ => {}
            }
            let before = workspace.topology.clone();
            for locale in [Locale::Ru, Locale::En] {
                let frame = ctx.run(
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
                            assert!(ui.min_rect().right() <= 268.0, "mode {mode}");
                        });
                    },
                );
                assert!(!frame.shapes.is_empty());
                assert_eq!(workspace.topology, before);
                if mode == 3 {
                    assert_eq!(editor.problem, Some(Problem::Changed));
                }
            }
        }
        assert!(editor.form.is_none());
        assert!(editor.pending_remove.is_some());
    }
}
