use super::{Locale, NodeId, Workspace, egui, label};
use netlab_topology::{
    DnsName,
    dns::{Ipv6Rrset, MAX_AAAA_PER_NAME, MAX_RR_TTL, RecordV6, Zone},
};
use std::{collections::BTreeSet, net::Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Name,
    Address,
    Ttl,
    Duplicate,
    Limit,
    Exists,
    Changed,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Name => tr(
                "Enter a valid hostname, such as lab.example.",
                "Введите имя узла, например lab.example.",
            ),
            Self::Address => tr(
                "Enter IPv6 addresses such as 2001:db8::8.",
                "Введите IPv6-адреса, например 2001:db8::8.",
            ),
            Self::Ttl => tr(
                "TTL must be between 0 and 2147483647 seconds.",
                "TTL должен быть от 0 до 2147483647 секунд.",
            ),
            Self::Duplicate => tr(
                "Do not enter the same address twice.",
                "Не указывайте один адрес дважды.",
            ),
            Self::Limit => tr(
                "Limit: 8 addresses per name, 256 DNS records per server.",
                "Не более 8 адресов на имя и 256 записей на сервер.",
            ),
            Self::Exists => tr(
                "This name already has AAAA records. Use Edit.",
                "У этого имени уже есть записи AAAA. Нажмите «Изменить».",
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
    addresses: String,
    ttl: String,
}

impl Draft {
    fn new(revision: u64, editing: Option<(&DnsName, &Ipv6Rrset)>) -> Self {
        let (editing, name, addresses, ttl) = match editing {
            Some((name, records)) => (
                Some(name.clone()),
                name.as_str().to_owned(),
                records
                    .addresses()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
                records.ttl().to_string(),
            ),
            None => (None, String::new(), String::new(), String::new()),
        };
        Self {
            revision,
            editing,
            name,
            addresses,
            ttl,
        }
    }

    fn records(&self) -> Result<(DnsName, Vec<RecordV6>), Problem> {
        let name = self
            .editing
            .clone()
            .or_else(|| DnsName::parse(self.name.trim()))
            .ok_or(Problem::Name)?;
        let ttl = match self.ttl.trim() {
            "" => 60,
            text => text
                .parse()
                .ok()
                .filter(|ttl| *ttl <= MAX_RR_TTL)
                .ok_or(Problem::Ttl)?,
        };
        let mut seen = BTreeSet::new();
        let mut records = Vec::new();
        for token in self
            .addresses
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
        {
            let address = token.parse::<Ipv6Addr>().map_err(|_| Problem::Address)?;
            if !seen.insert(address) {
                return Err(Problem::Duplicate);
            }
            if records.len() == MAX_AAAA_PER_NAME {
                return Err(Problem::Limit);
            }
            records.push(RecordV6 { address, ttl });
        }
        if records.is_empty() {
            return Err(Problem::Address);
        }
        Ok((name, records))
    }

    fn save(&self, workspace: &mut Workspace, id: NodeId) -> Result<(), Problem> {
        if self.revision != workspace.revision {
            return Err(Problem::Changed);
        }
        let (name, records) = self.records()?;
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .unwrap_or_default();
        match (self.editing.is_some(), config.zone.ipv6(&name).is_some()) {
            (false, true) => return Err(Problem::Exists),
            (true, false) => return Err(Problem::Changed),
            (true, true) => {
                remove_set(&mut config.zone, &name);
            }
            _ => {}
        }
        for record in records {
            if !config.zone.insert_ipv6(name.clone(), record) {
                return Err(Problem::Limit);
            }
        }
        workspace
            .set_dns(id, config)
            .then_some(())
            .ok_or(Problem::Limit)
    }
}

fn remove_set(zone: &mut Zone, name: &DnsName) -> bool {
    let Some(set) = zone.ipv6(name) else {
        return false;
    };
    let addresses = set.addresses().collect::<Vec<_>>();
    for address in addresses {
        zone.remove_ipv6(name, address);
    }
    true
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
        if !remove_set(&mut config.zone, name) {
            return Err(Problem::Changed);
        }
        workspace
            .set_dns(id, config)
            .then_some(())
            .ok_or(Problem::Limit)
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
            let addresses = ui.label(tr(
                "IPv6 addresses, separated by commas or new lines",
                "IPv6-адреса через запятую или с новой строки",
            ));
            if ui
                .add(
                    egui::TextEdit::multiline(&mut form.addresses)
                        .char_limit(512)
                        .desired_rows(3)
                        .desired_width(ui.available_width())
                        .hint_text("2001:db8::8\n2001:db8::9"),
                )
                .labelled_by(addresses.id)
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
                    .button(tr("Save AAAA records", "Сохранить записи AAAA"))
                    .clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
        } else if let Some((name, revision)) = &self.pending_remove {
            ui.label(tr(
                "Remove all AAAA addresses for this name?",
                "Удалить все адреса AAAA этого имени?",
            ));
            ui.label(name.as_str());
            let mut confirm = false;
            ui.horizontal_wrapped(|ui| {
                confirm = ui
                    .button(tr("Remove AAAA records", "Удалить записи AAAA"))
                    .clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
            if confirm {
                self.problem = Self::delete(workspace, id, name, *revision).err();
                self.pending_remove = None;
            }
        } else {
            if ui
                .button(tr("Add AAAA records", "Добавить записи AAAA"))
                .clicked()
            {
                self.form = Some(Draft::new(workspace.revision, None));
                self.problem = None;
            }
            let zone = workspace
                .topology
                .dns_config(id, false)
                .map(|config| &config.zone);
            if zone.is_none_or(|zone| !zone.has_ipv6()) {
                ui.weak(tr("No AAAA records yet.", "Записей AAAA пока нет."));
            }
            for (name, set) in zone.into_iter().flat_map(Zone::iter_ipv6) {
                ui.separator();
                ui.label(egui::RichText::new(name.as_str()).strong());
                for address in set.addresses() {
                    ui.monospace(address.to_string());
                }
                ui.weak(format!("TTL {}", set.ttl()));
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(tr("Edit", "Изменить")).clicked() {
                        self.form = Some(Draft::new(workspace.revision, Some((name, set))));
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
    fn editor_atomic_replace_preserves_a_startup_and_undo_after_cnl_reopen() {
        let (mut workspace, id) = setup();
        let share = DnsName::parse("lab.example").unwrap();
        let a = DnsRecord {
            address: "192.0.2.53".parse().unwrap(),
            ttl: 30,
        };
        let mut config = DnsConfig::default();
        assert!(config.zone.put(share.clone(), a));
        assert!(workspace.set_dns(id, config));
        let mut form = Draft::new(workspace.revision, None);
        form.name = "lab.example.".into();
        for (input, failure) in [
            ("", Problem::Address),
            ("192.0.2.53", Problem::Address),
            ("2001:db8::8,2001:db8:0::8", Problem::Duplicate),
        ] {
            form.addresses = input.into();
            assert_eq!(form.save(&mut workspace, id), Err(failure));
        }
        form.addresses = "2001:db8::8,\n2001:db8::9".into();
        form.ttl = "2147483648".into();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Ttl));
        form.ttl.clear();
        form.save(&mut workspace, id).unwrap();
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Changed));
        form.revision = workspace.revision;
        assert_eq!(form.save(&mut workspace, id), Err(Problem::Exists));
        workspace.topology.copy_running_to_startup(id).unwrap();

        let before = workspace.topology.dns_config(id, true).unwrap().clone();
        let mut edit = Draft::new(
            workspace.revision,
            Some((&share, before.zone.ipv6(&share).unwrap())),
        );
        edit.ttl = "90".into();
        edit.addresses = "2001:db8::10".into();
        edit.save(&mut workspace, id).unwrap();
        let bytes =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &workspace.topology).unwrap();
        let reopened = netlab_project_format::read_from(bytes).unwrap().project;
        let running = reopened.dns_config(id, false).unwrap();
        assert_eq!(running.zone.get(&share), Some(a));
        assert_eq!(running.zone.ipv6(&share).unwrap().ttl(), 90);
        assert_eq!(running.zone.ipv6(&share).unwrap().addresses().count(), 1);
        assert_eq!(reopened.dns_config(id, true), Some(&before));

        assert_eq!(
            Editor::delete(&mut workspace, id, &share, edit.revision),
            Err(Problem::Changed)
        );
        let revision = workspace.revision;
        Editor::delete(&mut workspace, id, &share, revision).unwrap();
        assert_eq!(
            workspace
                .topology
                .dns_config(id, false)
                .unwrap()
                .zone
                .get(&share),
            Some(a)
        );
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dns_config(id, false), Some(running));
    }

    #[test]
    fn egui_dns_ipv6_panel_fits_both_languages_and_cancels_stale_draft() {
        let (mut workspace, id) = setup();
        let mut form = Draft::new(workspace.revision, None);
        let part = "a".repeat(63);
        form.name = format!("{part}.{part}.{part}.{}", "b".repeat(61));
        form.addresses = "2001:db8:eeee:eeee:eeee:eeee:eeee:eeee".into();
        let name = form.records().unwrap().0;
        form.save(&mut workspace, id).unwrap();
        let ctx = egui::Context::default();
        let mut editor = Editor::default();
        for mode in 0..4 {
            match mode {
                1 => editor.form = Some(Draft::new(workspace.revision, None)),
                2 => {
                    let zone = &workspace.topology.dns_config(id, false).unwrap().zone;
                    editor.form = Some(Draft::new(
                        workspace.revision,
                        Some((&name, zone.ipv6(&name).unwrap())),
                    ));
                }
                3 => {
                    editor.form.as_mut().unwrap().revision = workspace.revision.wrapping_add(1);
                }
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
        assert!(editor.form.is_none());
        assert_eq!(editor.problem, Some(Problem::Changed));
    }
}
