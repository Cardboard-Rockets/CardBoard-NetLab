use crate::{Locale, NodeId, Profile, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::snmp::Config;

use super::label;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Stale,
    Server,
}

struct Draft {
    node: NodeId,
    revision: u64,
    source: Option<Config>,
    enabled: bool,
}

impl Draft {
    fn load(workspace: &Workspace, node: NodeId) -> Self {
        let source = workspace.topology.snmp_config(node, false);
        Self {
            node,
            revision: workspace.revision,
            source,
            enabled: source.is_some_and(|config| config.enabled),
        }
    }

    fn changed(&self) -> bool {
        self.enabled != self.source.is_some_and(|source| source.enabled)
    }

    fn stale(&self, workspace: &Workspace) -> bool {
        workspace.revision != self.revision
            || workspace.topology.snmp_config(self.node, false) != self.source
    }

    fn apply(&self, workspace: &mut Workspace) -> Result<(), Problem> {
        if self.stale(workspace) {
            return Err(Problem::Stale);
        }
        if !workspace
            .topology
            .node(self.node)
            .is_some_and(|node| node.profile == Profile::Server)
        {
            return Err(Problem::Server);
        }
        if self.changed() {
            let before = workspace.topology.clone();
            workspace
                .gui_console()
                .cli_set_running_snmp_config(
                    self.node,
                    Some(Config {
                        enabled: self.enabled,
                    }),
                )
                .map_err(|_| Problem::Server)?;
            workspace.record_history(before);
        }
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
        if self
            .draft
            .as_ref()
            .is_none_or(|draft| draft.node != node || (draft.stale(workspace) && !draft.changed()))
        {
            self.draft = Some(Draft::load(workspace, node));
            self.feedback = None;
        }
        let Some(draft) = &mut self.draft else { return };
        let stale = draft.stale(workspace);
        let running = workspace
            .topology
            .snmp_config(node, false)
            .unwrap_or_default();
        let startup = workspace
            .topology
            .snmp_config(node, true)
            .unwrap_or_default();
        egui::ScrollArea::vertical()
            .id_salt("snmp-server-settings")
            .show(ui, |ui| {
                ui.heading(tr("Virtual monitoring", "Виртуальный мониторинг"));
                ui.label(tr(
                    "Read-only. Only devices inside this project can query this server.",
                    "Только чтение. Запросы принимаются лишь от устройств этого проекта.",
                ));
                ui.label(if !running.enabled {
                    tr("Running: off", "Текущая конфигурация: выключено")
                } else if workspace.topology.powered(node) != Some(true) {
                    tr(
                        "Running: server powered off",
                        "Текущая конфигурация: сервер обесточен",
                    )
                } else if workspace.topology.host_ipv4(node, false).is_none() {
                    tr(
                        "Running: needs a static IPv4 address",
                        "Текущая конфигурация: нужен статический IPv4",
                    )
                } else {
                    tr(
                        "Running: virtual UDP 161",
                        "Текущая конфигурация: виртуальный UDP 161",
                    )
                });
                ui.weak(if startup.enabled {
                    tr("Startup: on", "При загрузке: включено")
                } else {
                    tr("Startup: off", "При загрузке: выключено")
                });
                if ui
                    .checkbox(
                        &mut draft.enabled,
                        tr("Enable monitoring", "Включить мониторинг"),
                    )
                    .changed()
                {
                    self.feedback = None;
                }
                if stale {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        tr(
                            "The project changed. Reload your settings before applying.",
                            "Проект изменился. Загрузите текущие настройки перед применением.",
                        ),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !stale && draft.changed(),
                            egui::Button::new(tr("Apply", "Применить")),
                        )
                        .clicked()
                    {
                        let result = draft.apply(workspace);
                        if result.is_ok() {
                            *draft = Draft::load(workspace, node);
                        }
                        self.feedback = Some(result);
                    }
                    if ui
                        .add_enabled(
                            stale || draft.changed(),
                            egui::Button::new(tr("Reload settings", "Загрузить настройки")),
                        )
                        .clicked()
                    {
                        *draft = Draft::load(workspace, node);
                        self.feedback = None;
                    }
                });
                match self.feedback {
                    Some(Ok(())) => {
                        ui.label(tr(
                            "Running configuration updated.",
                            "Текущая конфигурация обновлена.",
                        ));
                    }
                    Some(Err(Problem::Server)) => {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            tr("Select a virtual Server.", "Выберите виртуальный сервер."),
                        );
                    }
                    _ => {}
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn applies_once_leaves_startup_unchanged_and_rejects_stale_draft() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let node = workspace.topology.nodes().next().unwrap().0;
        let mut draft = Draft::load(&workspace, node);
        let competing = Draft::load(&workspace, node);
        let revision = workspace.revision;
        draft.apply(&mut workspace).unwrap();
        assert_eq!(workspace.revision, revision);
        assert_eq!(workspace.topology.snmp_config(node, false), None);
        draft.enabled = true;
        draft.apply(&mut workspace).unwrap();
        assert_eq!(workspace.revision, revision + 1);
        assert_eq!(
            workspace.topology.snmp_config(node, false),
            Some(Config { enabled: true })
        );
        assert_eq!(workspace.topology.snmp_config(node, true), None);
        assert_eq!(competing.apply(&mut workspace), Err(Problem::Stale));
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.snmp_config(node, false), None);
    }

    #[test]
    fn both_locales_fit_a_narrow_panel_even_with_stale_feedback() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let node = workspace.topology.nodes().next().unwrap().0;
        let before = workspace.topology.clone();
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut draft = Draft::load(&workspace, node);
            draft.enabled = true;
            draft.revision = draft.revision.wrapping_add(1);
            let mut editor = Editor {
                draft: Some(draft),
                feedback: None,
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
                        editor.show(ui, &mut workspace, node, locale);
                        assert!(ui.min_rect().right() <= 268.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(workspace.topology, before);
    }
}
