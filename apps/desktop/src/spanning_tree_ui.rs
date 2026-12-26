use super::{Endpoint, Locale, Text, Tick, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::spanning_tree::{Error, HELLO_TICKS, Phase, Role, Session};
use netlab_topology::{
    Medium, NodeId,
    spanning_tree::{Config, Mode, PathCost, Priority},
};
use std::sync::mpsc::{self, Receiver, TryRecvError};

#[derive(Default)]
pub(super) struct Draft {
    pub(super) open: bool,
    base: Option<Config>,
    candidate: Option<Config>,
    selected_port: Option<u16>,
    replaced: bool,
    rejected: bool,
}

impl Draft {
    fn follow(&mut self, current: Option<&Config>) {
        if self.base.as_ref() != current {
            self.replaced = self.base != self.candidate;
            self.base = current.cloned();
            self.candidate = self.base.clone();
            self.rejected = false;
        }
    }

    fn set_mode(&mut self, mode: Option<Mode>) {
        self.candidate = mode.map(|mode| {
            let mut cfg = self
                .candidate
                .take()
                .or_else(|| self.base.clone())
                .unwrap_or_else(|| Config::new(mode));
            cfg.mode = mode;
            cfg
        });
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> bool {
        if workspace.topology.powered(node) != Some(true)
            || workspace.topology.spanning_tree(node, false) != self.base.as_ref()
        {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_spanning_tree(node, self.candidate.clone())
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.base = self.candidate.clone();
        self.replaced = false;
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |key| locale.get(key);
        self.follow(workspace.topology.spanning_tree(node, false));
        let mode_name = |mode| match mode {
            None => tr(Text::TreeDisabled),
            Some(Mode::Stp) => "STP",
            Some(Mode::Rstp) => "RSTP",
        };
        let startup = workspace.topology.spanning_tree(node, true);
        let startup_label = startup.map_or_else(
            || mode_name(None).to_owned(),
            |cfg| {
                format!(
                    "{} · {} {}",
                    mode_name(Some(cfg.mode)),
                    tr(Text::TreePriority),
                    u16::from(cfg.priority)
                )
            },
        );
        let powered = workspace.topology.powered(node) == Some(true);
        let ports = workspace.topology.node(node).map(|device| device.ports());
        ui.push_id(("spanning-tree", node.get()), |ui| {
            ui.label(format!("{}: {startup_label}", tr(Text::TreeStartup)));
            if !powered {
                ui.label(tr(Text::TreePoweredOff));
            }
            ui.separator();
            ui.strong(tr(Text::TreeRunning));
            if self.replaced {
                ui.label(tr(Text::TreeDraftReplaced));
            }
            ui.add_enabled_ui(powered, |ui| {
                let previous_mode = self.candidate.as_ref().map(|cfg| cfg.mode);
                let mut mode = previous_mode;
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(Text::TreeMode));
                    egui::ComboBox::from_id_salt("mode")
                        .selected_text(mode_name(mode))
                        .show_ui(ui, |ui| {
                            for choice in [None, Some(Mode::Stp), Some(Mode::Rstp)] {
                                ui.selectable_value(&mut mode, choice, mode_name(choice));
                            }
                        });
                });
                if mode != previous_mode {
                    self.set_mode(mode);
                    self.replaced = false;
                }
                if let Some(cfg) = self.candidate.as_mut() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr(Text::TreePriority));
                        egui::ComboBox::from_id_salt("priority")
                            .selected_text(u16::from(cfg.priority).to_string())
                            .show_ui(ui, |ui| {
                                for priority in (0..=61_440).step_by(4096).filter_map(Priority::new)
                                {
                                    ui.selectable_value(
                                        &mut cfg.priority,
                                        priority,
                                        u16::from(priority).to_string(),
                                    );
                                }
                            });
                    });
                    if let Some(ports) = ports {
                        let copper = || {
                            ports
                                .iter()
                                .filter(|(_, port)| port.medium == Medium::Copper)
                        };
                        if !copper().any(|(id, _)| Some(id) == self.selected_port) {
                            self.selected_port = copper().next().map(|(id, _)| id);
                        }
                        if let Some(id) = self.selected_port {
                            ui.separator();
                            ui.horizontal_wrapped(|ui| {
                                ui.label(tr(Text::VlanPort));
                                let label = ports.get(id).map_or("—", |port| port.name);
                                egui::ComboBox::from_id_salt("port")
                                    .selected_text(label)
                                    .show_ui(ui, |ui| {
                                        for (id, port) in copper() {
                                            ui.selectable_value(
                                                &mut self.selected_port,
                                                Some(id),
                                                port.name,
                                            );
                                        }
                                    });
                            });
                        }
                        if let Some(id) = self.selected_port {
                            let old_cost = cfg.path_cost(id);
                            let mut automatic = old_cost.is_none();
                            if ui
                                .checkbox(&mut automatic, tr(Text::TreeAutoCost))
                                .changed()
                            {
                                cfg.set_path_cost(
                                    id,
                                    if automatic {
                                        None
                                    } else {
                                        PathCost::new(200_000)
                                    },
                                );
                            }
                            if let Some(cost) = cfg.path_cost(id) {
                                let mut value = u32::from(cost);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(tr(Text::TreePathCost));
                                    if ui
                                        .add(
                                            egui::DragValue::new(&mut value).range(1..=200_000_000),
                                        )
                                        .changed()
                                    {
                                        cfg.set_path_cost(id, PathCost::new(value));
                                    }
                                });
                            }
                        }
                    }
                }
                if ui
                    .add_enabled(
                        self.base != self.candidate,
                        egui::Button::new(tr(Text::ConfigApply)),
                    )
                    .clicked()
                {
                    self.rejected = !self.apply(workspace, node);
                }
                if self.rejected {
                    ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
                }
            });
        });
    }
}

// A single monitor per workspace. The worker only owns virtual tree data;
// it never mutates the project or advances the workspace packet simulation.
type Run = Result<(Session, bool), Error>;

#[derive(Default)]
pub(super) struct Monitor {
    ready: Option<Session>,
    pending: Option<Receiver<Run>>,
    requested_revision: u64,
    partial: bool,
    failed: bool,
}

impl Monitor {
    pub(super) fn poll(&mut self, revision: u64) {
        let fresh = self.requested_revision == revision;
        if !fresh {
            self.ready = None;
            self.partial = false;
            self.failed = false;
        }
        let Some(job) = &self.pending else { return };
        match job.try_recv() {
            Err(TryRecvError::Empty) => (),
            Ok(Ok((session, partial))) if fresh => {
                self.pending = None;
                self.ready = Some(session);
                self.partial = partial;
            }
            _ => {
                self.pending = None;
                self.failed = fresh;
            }
        }
    }

    fn launch(&mut self, work: impl FnOnce() -> Run + Send + 'static) {
        if self.pending.is_some() {
            return;
        }
        let (send, receive) = mpsc::sync_channel(1);
        self.failed = false;
        self.partial = false;
        match std::thread::Builder::new()
            .name("netlab-tree-preview".into())
            .spawn(move || {
                let _ = send.send(work());
            }) {
            Ok(_) => self.pending = Some(receive),
            Err(_) => self.failed = true,
        }
    }

    fn start(&mut self, workspace: &Workspace) {
        if self.pending.is_some() {
            return;
        }
        self.requested_revision = workspace.revision;
        self.ready = None;
        let snapshot = workspace.topology.clone();
        self.launch(move || Session::new(&snapshot).map(|session| (session, false)));
    }

    fn step(&mut self) {
        if let Some(mut session) = self.ready.take() {
            self.launch(move || {
                let target = Tick(session.time().0.saturating_add(HELLO_TICKS));
                let partial = match session.advance(target) {
                    Ok(()) => false,
                    Err(Error::Budget) => true,
                    Err(error) => return Err(error),
                };
                Ok((session, partial))
            });
        }
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        self.poll(workspace.revision);
        if workspace.topology.spanning_tree(node, false).is_none()
            || workspace.topology.powered(node) != Some(true)
        {
            return;
        }
        let tr = |key| locale.get(key);
        ui.separator();
        ui.strong(tr(Text::TreePreview));
        ui.weak(tr(Text::TreePreviewHint));
        let busy = self.pending.is_some();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new(tr(Text::TreeStart)))
                .clicked()
            {
                self.start(workspace);
            }
            if ui
                .add_enabled(
                    !busy && self.ready.is_some(),
                    egui::Button::new(tr(Text::TreeStep)),
                )
                .clicked()
            {
                self.step();
            }
        });
        if self.pending.is_some() {
            ui.label(tr(Text::TreeBusy));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(40));
        }
        if self.failed {
            ui.colored_label(ui.visuals().error_fg_color, tr(Text::TreePreviewError));
        }
        if self.partial {
            ui.label(tr(Text::TreePreviewPartial));
        }
        let Some(session) = self.ready.as_ref() else {
            return;
        };
        let sec = session.time().0 as f64 * netlab_simulation_core::MICROS_PER_TICK as f64 / 1e6;
        ui.label(format!("{}: {sec:.3}", tr(Text::TreeTime)));
        if let Some((root, cost)) = session.root(node) {
            let name = session
                .project()
                .node(root.node)
                .map_or("—", |device| device.name.as_str());
            ui.label(format!(
                "{}: {name} (#{}), {} {}; {} {}",
                tr(Text::TreeRoot),
                root.node.get(),
                tr(Text::TreePriority),
                u16::from(root.priority),
                tr(Text::TreePathCost),
                cost
            ));
        }
        let Some(device) = session.project().node(node) else {
            return;
        };
        // One wrapped row per port, so a narrow device window needs no
        // horizontal scrollbar even with long localized role/state labels.
        for (port, descriptor) in device
            .ports()
            .iter()
            .filter(|(_, port)| port.medium == Medium::Copper)
        {
            ui.horizontal_wrapped(|ui| {
                ui.monospace(descriptor.name);
                if let Some(view) = session.port(Endpoint { node, port }) {
                    let role = match view.role {
                        Role::Edge => Text::TreeRoleEdge,
                        Role::Root => Text::TreeRoleRoot,
                        Role::Designated => Text::TreeRoleDesignated,
                        Role::Alternate => Text::TreeRoleAlternate,
                        Role::Unmanaged => Text::TreeRoleUnmanaged,
                    };
                    let phase = match view.phase {
                        Phase::Discarding => Text::TreeDiscarding,
                        Phase::Listening => Text::TreeListening,
                        Phase::Learning => Text::TreeLearning,
                        Phase::Forwarding => Text::TreeForwarding,
                    };
                    ui.label(format!(
                        "{}: {} · {}: {}",
                        tr(Text::TreeRole),
                        tr(role),
                        tr(Text::TreePhase),
                        tr(phase)
                    ));
                } else {
                    ui.weak(tr(Text::TreeNotParticipating));
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EquipmentModel, Kind};
    use netlab_device_cli::Session as Cli;
    use std::io::Cursor;

    #[test]
    fn offline_monitor_observes_triangle_and_drops_stale_worker_results() {
        use crate::Change;
        use std::time::{Duration, Instant};
        fn wait(monitor: &mut Monitor, revision: u64) {
            let deadline = Instant::now() + Duration::from_secs(3);
            while monitor.pending.is_some() && Instant::now() < deadline {
                monitor.poll(revision);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(monitor.pending.is_none());
            assert!(!monitor.failed);
        }
        let mut ws = Workspace::new();
        let [a, b, c] = std::array::from_fn(|_| {
            assert!(ws.add(Kind::Switch));
            let node = ws.selected.unwrap();
            ws.topology
                .set_running_spanning_tree(node, Some(Config::new(Mode::Stp)))
                .unwrap();
            node
        });
        let ep = |node, port| Endpoint { node, port };
        for (a, b) in [
            (ep(a, 0), ep(b, 0)),
            (ep(a, 1), ep(c, 0)),
            (ep(b, 1), ep(c, 1)),
        ] {
            assert!(ws.change(Change::Connect {
                a,
                b,
                cable: Some(Medium::Copper)
            }));
        }
        let before = ws.topology.clone();
        let rev = ws.revision;
        let mut monitor = Monitor::default();
        monitor.start(&ws);
        wait(&mut monitor, rev);
        assert_eq!(monitor.ready.as_ref().unwrap().time(), Tick(0));
        for _ in 0..20 {
            monitor.step();
            wait(&mut monitor, rev);
        }
        let session = monitor.ready.as_ref().unwrap();
        assert_eq!(session.time(), Tick(20 * HELLO_TICKS));
        assert_eq!(session.root(c).unwrap().0.node, a);
        assert_eq!(session.port(ep(c, 1)).unwrap().role, Role::Alternate);
        assert_eq!(session.port(ep(c, 1)).unwrap().phase, Phase::Discarding);
        assert_eq!(session.port(ep(c, 0)).unwrap().phase, Phase::Forwarding);
        assert_eq!(ws.topology, before);
        assert_eq!(ws.revision, rev);
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(305.0);
                    monitor.show(ui, &ws, c, locale);
                });
            });
        }
        monitor.step();
        assert!(ws.history(false));
        wait(&mut monitor, ws.revision);
        assert!(monitor.ready.is_none());
        monitor.start(&ws);
        wait(&mut monitor, ws.revision);
        assert_eq!(monitor.ready.as_ref().unwrap().time(), Tick(0));
        assert_eq!(monitor.ready.as_ref().unwrap().port(ep(c, 1)), None);
    }

    #[test]
    fn switch_panel_edit_is_undoable_and_round_trips_without_overwriting_startup() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let startup = Config::new(Mode::Stp);
        ws.topology
            .set_running_spanning_tree(node, Some(startup.clone()))
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();

        let mut panel = Draft::default();
        panel.follow(ws.topology.spanning_tree(node, false));
        panel.set_mode(Some(Mode::Rstp));
        let cfg = panel.candidate.as_mut().unwrap();
        cfg.priority = Priority::new(4096).unwrap();
        cfg.set_path_cost(23, PathCost::new(35));
        let running = cfg.clone();
        let before = ws.undo.len();
        assert!(panel.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), before + 1);
        assert!(panel.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), before + 1);
        let mut cli = Cli::default();
        let output = cli
            .execute(&mut ws.topology, node, "show spanning-tree")
            .unwrap()
            .output;
        assert!(output.contains("spanning-tree mode rstp"));
        assert!(output.contains("FastEthernet0/24 cost 35"));
        assert!(ws.history(false));
        assert_eq!(ws.topology.spanning_tree(node, false), Some(&startup));
        assert!(ws.history(true));
        let mut bytes =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        bytes.set_position(0);
        let reopened = netlab_project_format::read_from(bytes).unwrap();
        assert_eq!(reopened.project.spanning_tree(node, false), Some(&running));
        assert_eq!(reopened.project.spanning_tree(node, true), Some(&startup));
    }

    #[test]
    fn console_edit_prevents_stale_panel_apply_and_power_off_prevents_writes() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let node = ws.selected.unwrap();
        let mut panel = Draft::default();
        panel.set_mode(Some(Mode::Stp));
        let mut cli = Cli::default();
        for line in ["enable", "configure terminal", "spanning-tree mode rstp"] {
            cli.execute(&mut ws.topology, node, line).unwrap();
        }
        let external = ws.topology.spanning_tree(node, false).unwrap().clone();
        assert!(!panel.apply(&mut ws, node));
        panel.follow(ws.topology.spanning_tree(node, false));
        assert!(panel.replaced);
        assert_eq!(panel.candidate, Some(external.clone()));
        panel.set_mode(None);
        ws.topology.set_power(node, false).unwrap();
        assert!(!panel.apply(&mut ws, node));
        assert_eq!(ws.topology.spanning_tree(node, false), Some(&external));
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.set_width(305.0);
                panel.show(ui, &mut ws, node, Locale::Ru);
            });
        });
        assert_eq!(ws.topology.spanning_tree(node, false), Some(&external));
    }
}
