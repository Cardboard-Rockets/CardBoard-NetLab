use super::{Locale, NodeId, Workspace, egui, label};
use netlab_topology::{
    DnsName as Name,
    dns::{ExtraData, ExtraKind as Kind, ExtraRrset, MAX_EXTRA_PER_KIND, MAX_RR_TTL, Zone},
};
use std::{collections::BTreeSet, net::Ipv4Addr};

const KINDS: [Kind; 4] = [Kind::Mx, Kind::Ns, Kind::Ptr, Kind::Txt];

fn caption(kind: Kind) -> &'static str {
    match kind {
        Kind::Mx => "MX",
        Kind::Ns => "NS",
        Kind::Ptr => "PTR",
        Kind::Txt => "TXT",
    }
}

fn display(value: &ExtraData, quote: bool) -> String {
    match value {
        ExtraData::Mx {
            preference,
            exchange,
        } => format!("{preference} {}", exchange.as_str()),
        ExtraData::Ns(name) | ExtraData::Ptr(name) => name.as_str().to_owned(),
        ExtraData::Txt(text) if quote => format!("{text:?}"),
        ExtraData::Txt(text) => text.clone(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Owner,
    Value,
    Ttl,
    Duplicate,
    Limit,
    Exists,
    Alias,
    Changed,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Owner => tr("Enter a valid DNS name.", "Введите корректное имя DNS."),
            Self::Value => tr(
                "Check the format on each line. TXT allows up to 255 bytes per line.",
                "Проверьте формат каждой строки. В TXT допускается до 255 байт на строку.",
            ),
            Self::Ttl => tr(
                "TTL must be between 0 and 2147483647 seconds.",
                "TTL должен быть от 0 до 2147483647 секунд.",
            ),
            Self::Duplicate => tr(
                "Each value must be unique.",
                "Значения не должны повторяться.",
            ),
            Self::Limit => tr(
                "Limit: 8 values in a set and 256 records on a server.",
                "Не более 8 значений в наборе и 256 записей на сервер.",
            ),
            Self::Exists => tr(
                "This set already exists. Use Edit.",
                "Этот набор уже существует. Нажмите «Изменить».",
            ),
            Self::Alias => tr(
                "This name is already a CNAME alias.",
                "Это имя уже используется как псевдоним CNAME.",
            ),
            Self::Changed => tr(
                "The project changed. Open the form again.",
                "Проект изменился. Откройте форму заново.",
            ),
        }
    }
}

struct Draft {
    revision: u64,
    editing: Option<Name>,
    owner: String,
    values: String,
    ttl: String,
}

impl Draft {
    fn new(revision: u64, editing: Option<(&Name, &ExtraRrset)>) -> Self {
        let (editing, owner, values, ttl) = match editing {
            Some((name, set)) => (
                Some(name.clone()),
                name.as_str().to_owned(),
                set.values()
                    .map(|value| display(value, false))
                    .collect::<Vec<_>>()
                    .join("\n"),
                set.ttl().to_string(),
            ),
            None => (None, String::new(), String::new(), String::new()),
        };
        Self {
            revision,
            editing,
            owner,
            values,
            ttl,
        }
    }

    fn owner(&self, kind: Kind) -> Result<Name, Problem> {
        if let Some(owner) = &self.editing {
            return Ok(owner.clone());
        }
        let input = self.owner.trim();
        if kind == Kind::Ptr
            && let Ok(ip) = input.parse::<Ipv4Addr>()
        {
            let [a, b, c, d] = ip.octets();
            return Name::parse(&format!("{d}.{c}.{b}.{a}.in-addr.arpa")).ok_or(Problem::Owner);
        }
        Name::parse(input).ok_or(Problem::Owner)
    }

    fn parsed_values(&self, kind: Kind) -> Result<BTreeSet<ExtraData>, Problem> {
        let mut values = BTreeSet::new();
        // TXT spaces are data. A blank line is a valid, empty TXT value.
        for line in self.values.split('\n') {
            if values.len() >= MAX_EXTRA_PER_KIND {
                return Err(Problem::Limit);
            }
            let value = match kind {
                Kind::Mx => {
                    let mut fields = line.split_ascii_whitespace();
                    let preference = fields
                        .next()
                        .and_then(|v| v.parse().ok())
                        .ok_or(Problem::Value)?;
                    let exchange = fields.next().and_then(Name::parse).ok_or(Problem::Value)?;
                    if fields.next().is_some() {
                        return Err(Problem::Value);
                    }
                    ExtraData::Mx {
                        preference,
                        exchange,
                    }
                }
                Kind::Ns => ExtraData::Ns(Name::parse(line.trim()).ok_or(Problem::Value)?),
                Kind::Ptr => ExtraData::Ptr(Name::parse(line.trim()).ok_or(Problem::Value)?),
                Kind::Txt => ExtraData::Txt(line.to_string()),
            };
            if !value.is_valid() {
                return Err(Problem::Value);
            }
            if !values.insert(value) {
                return Err(Problem::Duplicate);
            }
        }
        Ok(values)
    }

    fn apply(&self, workspace: &mut Workspace, id: NodeId, kind: Kind) -> Result<(), Problem> {
        if self.revision != workspace.revision {
            return Err(Problem::Changed);
        }
        let owner = self.owner(kind)?;
        let ttl = match self.ttl.trim() {
            "" => 60,
            text => text
                .parse()
                .ok()
                .filter(|ttl| *ttl <= MAX_RR_TTL)
                .ok_or(Problem::Ttl)?,
        };
        let values = self.parsed_values(kind)?;
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .unwrap_or_default();
        if config.zone.alias(&owner).is_some() {
            return Err(Problem::Alias);
        }
        if self.editing.is_some() {
            config
                .zone
                .remove_extra(&owner, kind)
                .ok_or(Problem::Changed)?;
        } else if config.zone.extra(&owner, kind).is_some() {
            return Err(Problem::Exists);
        }
        for value in values {
            if !config.zone.insert_extra(owner.clone(), value, ttl) {
                return Err(Problem::Limit);
            }
        }
        workspace
            .set_dns(id, config)
            .then_some(())
            .ok_or(Problem::Changed)
    }

    fn show(&mut self, ui: &mut egui::Ui, kind: Kind, locale: Locale) -> (bool, bool, bool) {
        let tr = |en, ru| label(locale, en, ru);
        let mut changed = false;
        if let Some(name) = &self.editing {
            ui.label(egui::RichText::new(name.as_str()).strong());
        } else {
            let title = ui.label(if kind == Kind::Ptr {
                tr(
                    "Reverse DNS name or IPv4 address",
                    "Обратное имя DNS или адрес IPv4",
                )
            } else {
                tr("DNS name", "Имя DNS")
            });
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.owner)
                        .desired_width(ui.available_width())
                        .char_limit(254),
                )
                .labelled_by(title.id)
                .changed();
        }
        let (text, hint) = match kind {
            Kind::Mx => (
                tr(
                    "One preference and hostname per line",
                    "Приоритет и имя узла на каждой строке",
                ),
                "10 mx1.example\n20 mx2.example",
            ),
            Kind::Ns | Kind::Ptr => (
                tr("One hostname per line", "Одно имя узла на строку"),
                "host.example",
            ),
            Kind::Txt => (
                tr(
                    "One text value per line. Spaces are preserved.",
                    "Одно значение на строку. Пробелы сохраняются.",
                ),
                "NetLab",
            ),
        };
        let title = ui.label(text);
        changed |= ui
            .add(
                egui::TextEdit::multiline(&mut self.values)
                    .desired_width(ui.available_width())
                    .desired_rows(3)
                    .char_limit(MAX_EXTRA_PER_KIND * 264)
                    .hint_text(hint),
            )
            .labelled_by(title.id)
            .changed();
        let title = ui.label(tr(
            "TTL in seconds (default: 60)",
            "TTL в секундах (по умолчанию: 60)",
        ));
        changed |= ui
            .add(
                egui::TextEdit::singleline(&mut self.ttl)
                    .desired_width(95.0)
                    .char_limit(10)
                    .hint_text("60"),
            )
            .labelled_by(title.id)
            .changed();
        let mut save = false;
        let mut cancel = false;
        ui.horizontal_wrapped(|ui| {
            save = ui.button(tr("Save records", "Сохранить записи")).clicked();
            cancel = ui.button(tr("Cancel", "Отмена")).clicked();
        });
        (save, cancel, changed)
    }
}

pub(super) struct Editor {
    kind: Kind,
    draft: Option<Draft>,
    removal: Option<(Name, u64)>,
    problem: Option<Problem>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            kind: Kind::Mx,
            draft: None,
            removal: None,
            problem: None,
        }
    }
}

impl Editor {
    fn remove(
        workspace: &mut Workspace,
        id: NodeId,
        kind: Kind,
        name: &Name,
        revision: u64,
    ) -> Result<(), Problem> {
        if workspace.revision != revision {
            return Err(Problem::Changed);
        }
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .ok_or(Problem::Changed)?;
        config
            .zone
            .remove_extra(name, kind)
            .ok_or(Problem::Changed)?;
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
            .draft
            .as_ref()
            .is_some_and(|d| d.revision != workspace.revision)
            || self
                .removal
                .as_ref()
                .is_some_and(|(_, rev)| *rev != workspace.revision)
        {
            self.draft = None;
            self.removal = None;
            self.problem = Some(Problem::Changed);
        }
        let prev = self.kind;
        ui.add_enabled_ui(self.draft.is_none() && self.removal.is_none(), |ui| {
            egui::ComboBox::from_id_salt(("dns-extra-kind", id.get()))
                .selected_text(caption(self.kind))
                .show_ui(ui, |ui| {
                    for kind in KINDS {
                        ui.selectable_value(&mut self.kind, kind, caption(kind));
                    }
                });
        });
        if prev != self.kind {
            self.problem = None;
        }
        if let Some(draft) = &mut self.draft {
            let (save, cancel, changed) = draft.show(ui, self.kind, locale);
            if changed || cancel {
                self.problem = None;
            }
            if save {
                self.problem = draft.apply(workspace, id, self.kind).err();
            }
            if cancel || (save && self.problem.is_none()) {
                self.draft = None;
            }
        } else if let Some((name, revision)) = &self.removal {
            ui.label(tr("Remove this record set?", "Удалить этот набор записей?"));
            ui.label(name.as_str());
            let mut confirm = false;
            let mut cancel = false;
            ui.horizontal_wrapped(|ui| {
                confirm = ui.button(tr("Remove records", "Удалить записи")).clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
            if confirm || cancel {
                self.problem = if confirm {
                    Self::remove(workspace, id, self.kind, name, *revision).err()
                } else {
                    None
                };
                self.removal = None;
            }
        } else {
            if ui.button(tr("Add records", "Добавить записи")).clicked() {
                self.draft = Some(Draft::new(workspace.revision, None));
                self.problem = None;
            }
            let zone = workspace
                .topology
                .dns_config(id, false)
                .map(|config| &config.zone);
            let kind = self.kind;
            let mut sets = zone
                .into_iter()
                .flat_map(Zone::iter_extra)
                .filter(|(_, set)| set.values().next().is_some_and(|data| data.kind() == kind))
                .peekable();
            if sets.peek().is_none() {
                ui.weak(tr(
                    "No records of this type yet.",
                    "Записей этого типа пока нет.",
                ));
            }
            for (name, set) in sets {
                ui.separator();
                ui.label(egui::RichText::new(name.as_str()).strong());
                for value in set.values() {
                    ui.label(display(value, true));
                }
                ui.weak(format!("TTL {}", set.ttl()));
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(tr("Edit", "Изменить")).clicked() {
                        self.draft = Some(Draft::new(workspace.revision, Some((name, set))));
                        self.problem = None;
                    }
                    if ui.small_button(tr("Remove", "Удалить")).clicked() {
                        self.removal = Some((name.clone(), workspace.revision));
                        self.problem = None;
                    }
                });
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
    fn extra_editor_save_is_atomic_and_survives_reopen_without_changing_startup() {
        let (mut workspace, id) = setup();
        let owner = Name::parse("lab.example").unwrap();
        let mut form = Draft::new(workspace.revision, None);
        form.owner = "LAB.example.".into();
        form.values = "10 mx.example\n010 MX.example.".into();
        assert_eq!(
            form.apply(&mut workspace, id, Kind::Mx),
            Err(Problem::Duplicate)
        );
        form.values = "65536 mx.example".into();
        assert_eq!(
            form.apply(&mut workspace, id, Kind::Mx),
            Err(Problem::Value)
        );
        form.values = "10 mx.example\n20 backup.example".into();
        form.apply(&mut workspace, id, Kind::Mx).unwrap();
        assert_eq!(
            form.apply(&mut workspace, id, Kind::Mx),
            Err(Problem::Changed)
        );
        form.revision = workspace.revision;
        assert_eq!(
            form.apply(&mut workspace, id, Kind::Mx),
            Err(Problem::Exists)
        );
        form.values = "  текст  ".into();
        form.apply(&mut workspace, id, Kind::Txt).unwrap();
        workspace.topology.copy_running_to_startup(id).unwrap();
        let startup = workspace.topology.dns_config(id, true).unwrap().clone();
        let mut edit = Draft::new(
            workspace.revision,
            Some((&owner, startup.zone.extra(&owner, Kind::Mx).unwrap())),
        );
        edit.ttl = "0".into();
        edit.values = "5 new.example".into();
        edit.apply(&mut workspace, id, Kind::Mx).unwrap();
        let bytes =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &workspace.topology).unwrap();
        let reopened = netlab_project_format::read_from(bytes).unwrap().project;
        let running = reopened.dns_config(id, false).unwrap();
        assert_eq!(running.zone.extra(&owner, Kind::Mx).unwrap().ttl(), 0);
        assert_eq!(
            running
                .zone
                .extra(&owner, Kind::Txt)
                .unwrap()
                .values()
                .next(),
            Some(&ExtraData::Txt("  текст  ".into()))
        );
        assert_eq!(reopened.dns_config(id, true), Some(&startup));
        assert_eq!(
            Editor::remove(&mut workspace, id, Kind::Mx, &owner, edit.revision),
            Err(Problem::Changed)
        );
        let revision = workspace.revision;
        Editor::remove(&mut workspace, id, Kind::Mx, &owner, revision).unwrap();
        assert!(
            workspace
                .topology
                .dns_config(id, false)
                .unwrap()
                .zone
                .extra(&owner, Kind::Mx)
                .is_none()
        );
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dns_config(id, false), Some(running));
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dns_config(id, false), Some(&startup));
    }

    #[test]
    fn extra_editor_fits_narrow_layout_both_languages() {
        let (mut workspace, id) = setup();
        let part = "a".repeat(63);
        let mut draft = Draft::new(workspace.revision, None);
        draft.owner = format!("{part}.{part}.{part}.{}", "b".repeat(61));
        draft.values = "Я".repeat(127);
        let owner = draft.owner(Kind::Txt).unwrap();
        draft.apply(&mut workspace, id, Kind::Txt).unwrap();
        let mut editor = Editor {
            kind: Kind::Txt,
            ..Default::default()
        };
        let ctx = egui::Context::default();
        for mode in 0..4 {
            match mode {
                1 => {
                    let zone = &workspace.topology.dns_config(id, false).unwrap().zone;
                    editor.draft = Some(Draft::new(
                        workspace.revision,
                        Some((&owner, zone.extra(&owner, Kind::Txt).unwrap())),
                    ));
                }
                2 => editor.draft.as_mut().unwrap().revision = workspace.revision.wrapping_add(1),
                3 => editor.removal = Some((owner.clone(), workspace.revision)),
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
            }
        }
        assert!(editor.draft.is_none() && editor.removal.is_some());
    }
}
