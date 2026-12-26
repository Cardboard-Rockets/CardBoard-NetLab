use super::label;
use crate::{Locale, NodeId, Profile, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::aaa::{Journal, Reason, Service};
use netlab_topology::aaa::Config;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Applied,
    Stale,
    WrongDevice,
}

struct Draft {
    node: NodeId,
    revision: u64,
    source: Option<Config>,
    value: Config,
}

impl Draft {
    fn load(workspace: &Workspace, node: NodeId) -> Self {
        let source = workspace.topology.aaa_config(node, false);
        Self {
            node,
            revision: workspace.revision,
            source,
            value: source.unwrap_or_default(),
        }
    }

    fn changed(&self) -> bool {
        self.value != self.source.unwrap_or_default()
    }

    fn stale(&self, workspace: &Workspace) -> bool {
        self.revision != workspace.revision
            || self.source != workspace.topology.aaa_config(self.node, false)
    }

    fn apply(&self, workspace: &mut Workspace) -> Status {
        if self.stale(workspace) {
            return Status::Stale;
        }
        if !workspace
            .topology
            .node(self.node)
            .is_some_and(|node| node.profile == Profile::Server)
        {
            return Status::WrongDevice;
        }
        if self.changed() {
            let before = workspace.topology.clone();
            if workspace
                .gui_console()
                .cli_set_running_aaa_config(self.node, Some(self.value))
                .is_err()
            {
                return Status::WrongDevice;
            }
            workspace.record_history(before);
        }
        Status::Applied
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    feedback: Option<Status>,
    virtual_console: super::remote_console_server::Editor,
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
            .aaa_config(node, false)
            .unwrap_or_default();
        let startup = workspace
            .topology
            .aaa_config(node, true)
            .unwrap_or_default();
        let on_off = |value| {
            if value {
                tr("on", "вкл.")
            } else {
                tr("off", "выкл.")
            }
        };
        egui::ScrollArea::vertical()
            .id_salt("aaa-server-settings")
            .show(ui, |ui| {
                ui.heading(tr("Access exercises", "Учебный доступ"));
                ui.label(tr(
                    "Virtual examples only. No real accounts or passwords.",
                    "Только виртуальные примеры. Без реальных учётных записей и паролей.",
                ));
                for (heading, config) in [
                    (tr("Running", "Сейчас"), running),
                    (tr("Startup", "При загрузке"), startup),
                ] {
                    ui.label(format!(
                        "{heading}: RADIUS {}, TACACS+ {}",
                        on_off(config.network_enabled),
                        on_off(config.administration_enabled)
                    ));
                }
                if workspace.topology.powered(node) != Some(true) {
                    ui.weak(tr("Server is powered off.", "Сервер выключен."));
                } else if workspace.topology.host_ipv4(node, false).is_none() {
                    ui.weak(tr(
                        "Set a static IPv4 address to receive requests.",
                        "Для запросов настройте статический IPv4.",
                    ));
                }
                let network = ui.checkbox(
                    &mut draft.value.network_enabled,
                    tr("Network access (RADIUS)", "Доступ к сети (RADIUS)"),
                );
                let admin = ui.checkbox(
                    &mut draft.value.administration_enabled,
                    tr(
                        "Device administration (TACACS+)",
                        "Администрирование (TACACS+)",
                    ),
                );
                if network.changed() || admin.changed() {
                    self.feedback = None;
                }
                if stale {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        tr(
                            "The project changed. Reload the settings to continue.",
                            "Проект изменился. Загрузите текущие настройки, чтобы продолжить.",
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
                        if result == Status::Applied {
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
                    Some(Status::Applied) => {
                        ui.label(tr(
                            "Running configuration updated.",
                            "Текущая конфигурация обновлена.",
                        ));
                    }
                    Some(Status::WrongDevice) => {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            tr("Select a virtual Server.", "Выберите виртуальный сервер."),
                        );
                    }
                    _ => {}
                }
                ui.separator();
                egui::CollapsingHeader::new(tr("Virtual console lesson", "Урок удалённой консоли"))
                    .id_salt(("remote-console-settings", node.get()))
                    .show(ui, |ui| {
                        self.virtual_console.show(ui, workspace, node, locale)
                    });
                journal_panel(ui, workspace.aaa.journal(&workspace.topology, node), locale);
            });
    }
}

fn journal_panel(ui: &mut egui::Ui, journal: Option<&Journal>, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    let protocol = |service| match service {
        Service::NetworkAccess => "RADIUS",
        Service::DeviceAdministration => "TACACS+",
    };
    ui.separator();
    ui.heading(tr("Decision journal", "Журнал решений"));
    ui.weak(tr(
        "Local to this server. Not saved with the project.",
        "Только для этого сервера. Не сохраняется в проекте.",
    ));
    for service in [Service::NetworkAccess, Service::DeviceAdministration] {
        let totals = journal.map(|log| log.totals(service)).unwrap_or_default();
        ui.label(format!(
            "{} · {} {} · {} {}",
            protocol(service),
            tr("Allowed:", "Допуск:"),
            totals.allowed,
            tr("Denied:", "Отказ:"),
            totals.denied,
        ));
    }
    let Some(journal) = journal.filter(|log| log.recent().len() > 0) else {
        ui.label(tr(
            "No delivered decisions yet.",
            "Доставленных решений пока нет.",
        ));
        return;
    };
    ui.collapsing(
        tr("Recent decisions", "Последние решения"),
        |ui| {
            for event in journal.recent().rev() {
                let outcome = match event.decision.reason {
                    Reason::Allowed => tr("Allowed", "Допуск"),
                    Reason::InsufficientRole | Reason::WrongServiceForOperation => {
                        tr("Role denied", "Отказ по роли")
                    }
                    Reason::UnrecognizedPrincipal | Reason::IncorrectExampleProof => {
                        tr("Identity rejected", "Личность отклонена")
                    }
                    Reason::ServiceOff => tr("Service disabled", "Служба выключена"),
                };
                ui.label(format!(
                    "#{} · {} · {outcome}",
                    event.ordinal,
                    protocol(event.service)
                ));
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn both_switches_apply_as_one_undo_without_touching_startup() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let node = workspace.topology.nodes().next().unwrap().0;
        let mut draft = Draft::load(&workspace, node);
        let competing = Draft::load(&workspace, node);
        let revision = workspace.revision;
        assert_eq!(draft.apply(&mut workspace), Status::Applied);
        assert_eq!(workspace.revision, revision);
        assert_eq!(workspace.topology.aaa_config(node, false), None);
        draft.value = Config {
            network_enabled: true,
            administration_enabled: true,
        };
        assert_eq!(draft.apply(&mut workspace), Status::Applied);
        assert_eq!(workspace.revision, revision + 1);
        assert_eq!(
            workspace.topology.aaa_config(node, false),
            Some(draft.value)
        );
        assert_eq!(workspace.topology.aaa_config(node, true), None);
        assert_eq!(competing.apply(&mut workspace), Status::Stale);
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.aaa_config(node, false), None);
    }

    #[test]
    fn stale_status_and_both_labels_fit_in_each_language_without_changing_the_project() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let node = workspace.topology.nodes().next().unwrap().0;
        let before = workspace.topology.clone();
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut draft = Draft::load(&workspace, node);
            draft.value.administration_enabled = true;
            draft.revision = draft.revision.wrapping_add(1);
            let mut editor = Editor {
                draft: Some(draft),
                feedback: None,
                virtual_console: Default::default(),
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
