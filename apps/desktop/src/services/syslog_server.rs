use crate::{Locale, NodeId, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::syslog::Config;

use super::label;

struct Draft {
    node: NodeId,
    revision: u64,
    source: Option<Config>,
    enabled: bool,
    severity: u8,
}

impl Draft {
    fn load(workspace: &Workspace, node: NodeId) -> Self {
        let source = workspace.topology.syslog_config(node, false);
        let value = source.unwrap_or_default();
        Self {
            node,
            revision: workspace.revision,
            source,
            enabled: value.enabled,
            severity: value.max_severity(),
        }
    }

    fn proposal(&self) -> Option<Config> {
        let value = Config::new(self.enabled, self.severity).expect("severity comes from 0..=7");
        (value != Config::default() || self.source.is_some()).then_some(value)
    }

    fn stale(&self, workspace: &Workspace) -> bool {
        workspace.revision != self.revision
            || workspace.topology.syslog_config(self.node, false) != self.source
    }

    fn apply(&self, workspace: &mut Workspace) -> bool {
        if self.stale(workspace) {
            return false;
        }
        let proposal = self.proposal();
        if proposal == self.source {
            return true;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_syslog_config(self.node, proposal)
            .is_err()
        {
            return false;
        }
        workspace.record_history(previous);
        true
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    clear_for: Option<(NodeId, u64)>,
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
        let reload = self.draft.as_ref().is_none_or(|draft| {
            draft.node != node || (draft.stale(workspace) && draft.proposal() == draft.source)
        });
        if reload {
            self.draft = Some(Draft::load(workspace, node));
        }
        let Some(draft) = &mut self.draft else { return };
        let current = workspace
            .topology
            .syslog_config(node, false)
            .unwrap_or_default();
        ui.heading(tr("Syslog collector", "Сервер Syslog"));
        ui.label(if current.enabled {
            tr(
                "Running: listening on virtual UDP 514",
                "Включён: слушает виртуальный UDP 514",
            )
        } else {
            tr("Running: collector off", "Сервер выключен")
        });
        ui.checkbox(
            &mut draft.enabled,
            tr("Enable collection", "Включить сбор сообщений"),
        );
        let threshold = tr(
            "Highest severity number to keep",
            "Записывать уровни до номера",
        );
        ui.label(threshold);
        egui::ComboBox::from_id_salt(("syslog-max-severity", node.get()))
            .selected_text(draft.severity.to_string())
            .show_ui(ui, |ui| {
                for n in 0..=7 {
                    ui.selectable_value(&mut draft.severity, n, n.to_string());
                }
            })
            .response
            .on_hover_text(threshold);
        ui.small(tr(
            "0 is the most urgent; 7 keeps every level.",
            "0 – самый срочный уровень; 7 сохраняет все уровни.",
        ));
        if draft.stale(workspace) {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "The project changed. Reload before editing.",
                    "Проект изменился. Загрузите текущие настройки.",
                ),
            );
            if ui
                .button(tr("Reload settings", "Загрузить настройки"))
                .clicked()
            {
                *draft = Draft::load(workspace, node);
            }
        } else if ui
            .add_enabled(
                draft.proposal() != draft.source,
                egui::Button::new(tr("Apply", "Применить")),
            )
            .clicked()
            && draft.apply(workspace)
        {
            *draft = Draft::load(workspace, node);
        }

        ui.separator();
        ui.heading(tr("Session journal", "Журнал сеанса"));
        ui.small(tr(
            "Rows are not saved to the project file.",
            "Записи не сохраняются в файл проекта.",
        ));
        let key = (node, workspace.revision);
        if self.clear_for != Some(key) {
            self.clear_for = None;
        }
        if workspace.syslog.rows(node).next().is_none() {
            self.clear_for = None;
            ui.label(tr(
                "No accepted messages yet.",
                "Принятых сообщений пока нет.",
            ));
            return;
        }
        if self.clear_for.is_some() {
            ui.label(tr(
                "Clear only this Server's journal?",
                "Очистить только журнал этого сервера?",
            ));
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr("Clear", "Очистить")).clicked() {
                    workspace.syslog.clear(node);
                    self.clear_for = None;
                }
                if ui.button(tr("Cancel", "Отмена")).clicked() {
                    self.clear_for = None;
                }
            });
        } else if ui
            .button(tr("Clear this journal…", "Очистить этот журнал…"))
            .clicked()
        {
            self.clear_for = Some(key);
        }
        for row in workspace.syslog.rows(node).rev() {
            ui.separator();
            ui.label(format!(
                "{} · {} {}",
                row.source_ipv4,
                tr("level", "уровень"),
                row.severity
            ));
            ui.small(format!("{} / {}", row.app, row.id));
            ui.add(egui::Label::new(&row.text).wrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Endpoint, Kind};
    use netlab_packet_core::syslog::{Message, send};
    use netlab_topology::HostIpv4;
    use std::io::Cursor;

    fn lab() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        assert!(ws.change(Change::Connect {
            a: Endpoint { node: pc, port: 0 },
            b: Endpoint {
                node: server,
                port: 0
            },
            cable: None,
        }));
        for (node, last) in [(pc, 20), (server, 30)] {
            ws.topology
                .set_running_host_ipv4(node, HostIpv4::new([192, 0, 2, last].into(), 24).ok())
                .unwrap();
        }
        (ws, pc, server)
    }

    #[test]
    fn editor_changes_are_undoable_and_stale_changes_are_rejected() {
        let (mut ws, _, server) = lab();
        let mut old = Draft::load(&ws, server);
        let initial_revision = ws.revision;
        assert!(old.apply(&mut ws));
        assert_eq!(ws.revision, initial_revision);
        let mut edit = Draft::load(&ws, server);
        edit.enabled = true;
        edit.severity = 4;
        assert!(edit.apply(&mut ws));
        assert_eq!(ws.revision, initial_revision + 1);
        old.enabled = true;
        old.severity = 6;
        assert!(!old.apply(&mut ws));
        assert_eq!(
            ws.topology.syslog_config(server, false),
            Config::new(true, 4)
        );
        assert_eq!(ws.topology.syslog_config(server, true), None);
        assert!(ws.history(false));
        assert_eq!(ws.topology.syslog_config(server, false), None);
    }

    #[test]
    fn journal_displays_in_narrow_layout_and_does_not_survive_open() {
        let (mut ws, pc, server) = lab();
        ws.topology
            .set_running_syslog_config(server, Config::new(true, 5))
            .unwrap();
        ws.topology.copy_running_to_startup(server).unwrap();
        let text = "Событие виртуального устройства. ".repeat(5);
        let before = ws.topology.clone();
        let revision = ws.revision;
        assert!(
            ws.syslog.observe(
                send(
                    &ws.topology,
                    pc,
                    server,
                    Message {
                        facility: 16,
                        severity: 4,
                        host: "PC",
                        app: "NetLab",
                        id: "LAB",
                        text: &text,
                    }
                )
                .unwrap()
            )
        );
        assert_eq!(ws.topology, before);
        assert_eq!(ws.revision, revision);
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor {
                draft: None,
                clear_for: Some((server, ws.revision)),
            };
            let output = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &mut ws, server, locale);
                        assert!(ui.min_rect().right() <= 268.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened =
            Workspace::with_topology(netlab_project_format::read_from(archive).unwrap().project)
                .unwrap();
        assert_eq!(ws.syslog.rows(server).count(), 1);
        assert_eq!(reopened.syslog.rows(server).count(), 0);
        assert_eq!(
            reopened.topology.syslog_config(server, true),
            Config::new(true, 5)
        );
        assert_eq!(reopened.topology, before);
        ws.remove(server);
        assert_eq!(ws.syslog.rows(server).count(), 0);
    }
}
