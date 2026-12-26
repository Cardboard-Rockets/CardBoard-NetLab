use super::{Locale, Text, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::vtp::{Preview, State};
use netlab_topology::{
    NodeId, Profile,
    vtp::{Config, Mode},
};
use std::{
    sync::mpsc::{self, TryRecvError},
    time::Duration,
};

const MODES: [Mode; 4] = [Mode::Off, Mode::Server, Mode::Client, Mode::Transparent];

fn mode_label(mode: Mode) -> Text {
    match mode {
        Mode::Off => Text::VtpOff,
        Mode::Server => Text::VtpServer,
        Mode::Client => Text::VtpClient,
        Mode::Transparent => Text::VtpTransparent,
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Fields {
    domain: String,
    mode: Mode,
}

impl Fields {
    fn from_config(config: Option<&Config>) -> Self {
        config.map_or_else(Self::default, |config| Self {
            domain: config.domain().into(),
            mode: config.mode(),
        })
    }

    fn config(&self) -> Result<Option<Config>, ()> {
        if self.domain.is_empty() && self.mode == Mode::Off {
            return Ok(None);
        }
        Config::new(self.domain.clone(), self.mode)
            .map(Some)
            .ok_or(())
    }
}

#[derive(Default)]
pub(super) struct Draft {
    target: Option<NodeId>,
    revision: u64,
    base: Fields,
    edited: Fields,
    rejected: bool,
    monitor: Monitor,
}

impl Draft {
    fn reset(&mut self, workspace: &Workspace, node: NodeId) {
        self.target = Some(node);
        self.revision = workspace.revision;
        self.base = Fields::from_config(workspace.topology.vtp(node, false));
        self.edited = self.base.clone();
        self.rejected = false;
    }

    fn sync(&mut self, workspace: &Workspace, node: NodeId) {
        if self.target != Some(node)
            || (self.revision != workspace.revision && self.edited == self.base)
        {
            self.reset(workspace, node);
        }
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> bool {
        if self.target != Some(node)
            || self.revision != workspace.revision
            || workspace.topology.powered(node) != Some(true)
        {
            return false;
        }
        let Ok(next) = self.edited.config() else {
            return false;
        };
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_vtp(node, next)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.reset(workspace, node);
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        if !workspace
            .topology
            .node(node)
            .is_some_and(|item| item.profile == Profile::Switch)
        {
            return;
        }
        self.sync(workspace, node);
        let tr = |key| locale.get(key);
        egui::CollapsingHeader::new(tr(Text::VtpTitle))
            .id_salt(("vtp-config", node.get()))
            .show(ui, |ui| {
                ui.weak(tr(Text::VtpHint));
                for (startup, label) in [(false, Text::VtpRunning), (true, Text::TreeStartup)] {
                    let fields = Fields::from_config(workspace.topology.vtp(node, startup));
                    let domain = if fields.domain.is_empty() {
                        tr(Text::VtpNoDomain)
                    } else {
                        &fields.domain
                    };
                    ui.label(format!(
                        "{}: {} · {domain}",
                        tr(label),
                        tr(mode_label(fields.mode))
                    ));
                }

                let powered = workspace.topology.powered(node) == Some(true);
                let stale = self.revision != workspace.revision;
                ui.add_enabled_ui(powered && !stale, |ui| {
                    let label = ui.label(tr(Text::VtpDomain));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.edited.domain)
                            .desired_width(ui.available_width().min(140.0))
                            .char_limit(64),
                    )
                    .labelled_by(label.id);
                    egui::ComboBox::from_id_salt(("vtp-mode", node.get()))
                        .selected_text(tr(mode_label(self.edited.mode)))
                        .show_ui(ui, |ui| {
                            for mode in MODES {
                                ui.selectable_value(
                                    &mut self.edited.mode,
                                    mode,
                                    tr(mode_label(mode)),
                                );
                            }
                        });
                });
                let invalid = self.edited.config().is_err();
                if stale {
                    ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
                } else if invalid {
                    ui.colored_label(ui.visuals().error_fg_color, tr(Text::VtpInvalid));
                } else if self.rejected {
                    ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
                }
                ui.horizontal_wrapped(|ui| {
                    let dirty = self.edited != self.base;
                    if ui
                        .add_enabled(
                            powered && !stale && dirty && !invalid,
                            egui::Button::new(tr(Text::ConfigApply)),
                        )
                        .clicked()
                    {
                        self.rejected = !self.apply(workspace, node);
                    }
                    if ui
                        .add_enabled(dirty || stale, egui::Button::new(tr(Text::AggDiscard)))
                        .clicked()
                    {
                        self.reset(workspace, node);
                    }
                });
                self.monitor
                    .show(ui, workspace, node, locale, self.edited != self.base);
            });
    }
}

const DISPLAY_LIMIT: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckKey {
    revision: u64,
    node: NodeId,
}

struct Snapshot {
    state: State,
    rows: Vec<(u16, String)>,
    omitted: usize,
}

impl Snapshot {
    fn from_preview(view: &Preview, node: NodeId) -> Self {
        let mut rows = Vec::new();
        let mut omitted = 0;
        if let Some(registry) = view.learned(node) {
            for (id, name) in registry.entries() {
                if rows.len() < DISPLAY_LIMIT {
                    rows.push((id.into(), name.into()));
                } else {
                    omitted += 1;
                }
            }
        }
        Self {
            state: view.state(node),
            rows,
            omitted,
        }
    }
}

type Outcome = Option<Snapshot>;

#[derive(Default)]
struct Monitor {
    pending: Option<(CheckKey, mpsc::Receiver<Outcome>)>,
    ready: Option<(CheckKey, Outcome)>,
}

impl Monitor {
    fn poll(&mut self, current: CheckKey) {
        if self.ready.as_ref().is_some_and(|(key, _)| *key != current) {
            self.ready = None;
        }
        let Some((key, rx)) = &self.pending else {
            return;
        };
        let outcome = match rx.try_recv() {
            Ok(view) => view,
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        if *key == current {
            self.ready = Some((*key, outcome));
        }
        self.pending = None;
    }

    fn start(&mut self, key: CheckKey, workspace: &Workspace, ctx: egui::Context) {
        if self.pending.is_some() {
            return;
        }
        self.ready = None;
        let topology = workspace.topology.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let spawn = std::thread::Builder::new()
            .name("netlab-vlan-distribution-check".into())
            .spawn(move || {
                let snapshot = Preview::new(&topology)
                    .ok()
                    .map(|view| Snapshot::from_preview(&view, key.node));
                let _ = tx.send(snapshot);
                ctx.request_repaint();
            });
        if spawn.is_ok() {
            self.pending = Some((key, rx));
        } else {
            self.ready = Some((key, None));
        }
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        node: NodeId,
        locale: Locale,
        dirty: bool,
    ) {
        let key = CheckKey {
            revision: workspace.revision,
            node,
        };
        self.poll(key);
        let tr = |key| locale.get(key);
        ui.separator();
        if workspace.topology.powered(node) != Some(true) {
            ui.weak(tr(Text::VlanPoweredOff));
            return;
        }
        if dirty {
            ui.weak(tr(Text::VtpDirty));
            return;
        }
        if ui
            .add_enabled(
                self.pending.is_none(),
                egui::Button::new(tr(Text::VtpCheck)),
            )
            .clicked()
        {
            self.start(key, workspace, ui.ctx().clone());
        }
        if self.pending.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(32));
            ui.weak(tr(Text::VtpChecking));
            return;
        }
        let Some((_, outcome)) = &self.ready else {
            ui.weak(tr(Text::VtpUnchecked));
            return;
        };
        let Some(snapshot) = outcome else {
            ui.colored_label(ui.visuals().error_fg_color, tr(Text::VtpFailed));
            return;
        };

        let name = |server| {
            workspace
                .topology
                .node(server)
                .map_or("—", |node| node.name.as_str())
        };
        match snapshot.state {
            State::Off => ui.label(tr(Text::VtpObservedOff)),
            State::NoServer => ui.label(tr(Text::VtpNoServer)),
            State::Origin => ui.label(tr(Text::VtpOrigin)),
            State::Relays { server } => {
                ui.label(format!("{} {}", tr(Text::VtpRelay), name(server)))
            }
            State::Learns { server } => {
                ui.label(format!("{} {}", tr(Text::VtpLearns), name(server)))
            }
            State::MultipleServers => {
                ui.colored_label(ui.visuals().warn_fg_color, tr(Text::VtpConflict))
            }
        };
        if matches!(snapshot.state, State::Learns { .. }) {
            egui::ScrollArea::vertical()
                .id_salt("learned-vlans")
                .max_height(120.0)
                .show(ui, |ui| {
                    for (id, name) in &snapshot.rows {
                        ui.label(format!("{id} · {name}"));
                    }
                    if snapshot.omitted != 0 {
                        ui.weak(format!("{}: {}", tr(Text::VtpMore), snapshot.omitted));
                    }
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use std::io::Cursor;

    #[test]
    fn vtp_monitor_limits_real_learned_rows_and_drops_stale_worker_results() {
        use netlab_topology::{
            Command, Endpoint,
            vlan::{Allowed, Id, Port, SwitchConfig},
        };

        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let server = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let client = ws.selected.unwrap();
        let endpoints = [server, client].map(|node| Endpoint { node, port: 0 });
        ws.topology
            .apply(Command::Connect {
                a: endpoints[0],
                b: endpoints[1],
                cable: None,
            })
            .unwrap();
        for (node, mode) in [(server, Mode::Server), (client, Mode::Client)] {
            ws.topology
                .set_running_vtp(node, Config::new("Campus".into(), mode))
                .unwrap();
            let mut vlans = SwitchConfig::default();
            vlans.set_port(
                0,
                Port::Trunk {
                    native: Id::DEFAULT,
                    allowed: Allowed::default(),
                },
            );
            if node == server {
                for id in 2..=40 {
                    vlans
                        .registry_mut()
                        .configure(Id::new(id).unwrap(), format!("Lab{id}"))
                        .unwrap();
                }
            }
            ws.topology.set_running_switch_vlan(node, vlans).unwrap();
        }
        let before = ws.topology.clone();
        let view = Preview::new(&ws.topology).unwrap();
        let snapshot = Snapshot::from_preview(&view, client);
        assert_eq!(snapshot.state, State::Learns { server });
        assert_eq!(snapshot.rows.len(), DISPLAY_LIMIT);
        assert_eq!(snapshot.rows[1], (2, "Lab2".into()));
        assert_eq!(snapshot.omitted, 8);
        assert_eq!(ws.topology, before);

        let key = CheckKey {
            revision: ws.revision,
            node: client,
        };
        let other_node = CheckKey {
            node: server,
            ..key
        };
        let later = CheckKey {
            revision: key.revision.wrapping_add(1),
            ..key
        };
        let mut monitor = Monitor::default();
        for current in [other_node, later, key] {
            let (tx, rx) = mpsc::sync_channel(1);
            monitor.pending = Some((key, rx));
            tx.send(Some(Snapshot::from_preview(&view, client)))
                .unwrap_or_else(|_| panic!("closed"));
            monitor.poll(current);
            assert!(monitor.pending.is_none());
            assert_eq!(monitor.ready.is_some(), current == key);
        }
        monitor.poll(later);
        assert!(monitor.ready.is_none());
    }

    #[test]
    fn vtp_config_draft_is_atomic_persistent_and_undoable() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let node = ws.selected.unwrap();
        let startup = Config::new("Previous".into(), Mode::Off).unwrap();
        ws.topology
            .set_running_vtp(node, Some(startup.clone()))
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();
        let mut draft = Draft::default();
        draft.sync(&ws, node);

        draft.edited.mode = Mode::Client;
        draft.edited.domain = "bad domain".into();
        assert!(!draft.apply(&mut ws, node));
        assert_eq!(ws.topology.vtp(node, false), Some(&startup));
        draft.edited.domain = "Lab_A".into();
        let rev = ws.revision;
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.revision, rev.wrapping_add(1));
        let running = Config::new("Lab_A".into(), Mode::Client).unwrap();
        assert!(ws.history(false));
        assert_eq!(ws.topology.vtp(node, false), Some(&startup));
        assert!(ws.history(true));
        assert_eq!(ws.topology.vtp(node, false), Some(&running));
        assert_eq!(ws.topology.vtp(node, true), Some(&startup));
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let restored = netlab_project_format::read_from(bytes).unwrap().project;
        assert_eq!(restored.vtp(node, false), Some(&running));
        assert_eq!(restored.vtp(node, true), Some(&startup));

        draft.sync(&ws, node);
        draft.edited = Fields::default();
        let original = ws.topology.clone();
        ws.topology.set_power(node, false).unwrap();
        ws.record_if_changed(original);
        assert!(!draft.apply(&mut ws, node));
        draft.reset(&ws, node);
        draft.edited = Fields::default();
        assert!(!draft.apply(&mut ws, node));
        assert_eq!(ws.topology.vtp(node, false), Some(&running));

        assert!(ws.history(false));
        draft.sync(&ws, node);
        assert!(!draft.apply(&mut ws, node)); // The dirty draft predates Undo.
        draft.reset(&ws, node);
        draft.edited = Fields::default();
        assert!(draft.apply(&mut ws, node));
        assert!(ws.topology.vtp(node, false).is_none());
        assert_eq!(ws.topology.vtp(node, true), Some(&startup));
    }

    #[test]
    fn vtp_panel_renders_in_both_languages_at_narrow_width() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let node = ws.selected.unwrap();
        let mut draft = Draft::default();
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(178.0, 360.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let id = ui.make_persistent_id(("vtp-config", node.get()));
                        let mut state =
                            egui::collapsing_header::CollapsingState::load_with_default_open(
                                ctx, id, true,
                            );
                        state.set_open(true);
                        state.store(ctx);
                        draft.show(ui, &mut ws, node, locale);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            assert!(ws.topology.vtp(node, false).is_none());
        }
    }
}
