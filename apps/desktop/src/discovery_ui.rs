use super::{Locale, Text, Tick, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::discovery::{Error, Session};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::{
    Medium, NodeId, Project,
    discovery::{Config, Direction, Protocol},
};
use std::sync::mpsc::{self, Receiver, TryRecvError};

#[derive(Default)]
pub(super) struct Draft {
    pub(super) open: bool,
    base: Config,
    candidate: Config,
    selected_port: Option<u16>,
    rejected: bool,
}

impl Draft {
    fn reset(&mut self, current: Config) {
        self.base = current.clone();
        self.candidate = current;
        self.rejected = false;
    }

    fn dirty(&self) -> bool {
        self.base != self.candidate
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> bool {
        if workspace.topology.powered(node) != Some(true)
            || workspace
                .topology
                .discovery(node, false)
                .cloned()
                .unwrap_or_default()
                != self.base
        {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_discovery(node, self.candidate.clone())
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.base = self.candidate.clone();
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
        let current = workspace
            .topology
            .discovery(node, false)
            .cloned()
            .unwrap_or_default();
        if !self.dirty() && current != self.base {
            self.reset(current.clone());
        }
        let stale = self.base != current;
        let powered = workspace.topology.powered(node) == Some(true);
        let Some(ports) = workspace.topology.node(node).map(|d| d.ports()) else {
            return;
        };
        let startup = workspace.topology.discovery(node, true);
        let state = |enabled| {
            if enabled {
                tr(Text::DiscoveryOn)
            } else {
                tr(Text::DiscoveryOff)
            }
        };
        let cdp = startup.is_some_and(|cfg| cfg.cdp_enabled);
        let lldp = startup.is_some_and(|cfg| cfg.lldp_enabled);
        ui.push_id(("discovery-config", node.get()), |ui| {
            ui.label(format!(
                "{}: CDP {}, LLDP {}",
                tr(Text::TreeStartup),
                state(cdp),
                state(lldp)
            ));
            ui.strong(tr(Text::VlanCurrent));
            if !powered {
                ui.label(tr(Text::DiscoveryDeviceOff));
            }
            if stale {
                ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
            }
            ui.add_enabled_ui(powered && !stale, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.candidate.cdp_enabled, tr(Text::DiscoveryCdp));
                    ui.checkbox(&mut self.candidate.lldp_enabled, tr(Text::DiscoveryLldp));
                });
                ui.weak(tr(Text::DiscoveryOverrides));
                let copper = || {
                    ports
                        .iter()
                        .filter(|(_, port)| port.medium == Medium::Copper)
                };
                if !copper().any(|(id, _)| Some(id) == self.selected_port) {
                    self.selected_port = copper().next().map(|(id, _)| id);
                }
                if let Some(selected) = self.selected_port {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr(Text::VlanPort));
                        egui::ComboBox::from_id_salt("port")
                            .selected_text(ports.get(selected).map_or("—", |port| port.name))
                            .show_ui(ui, |ui| {
                                for (id, desc) in copper() {
                                    ui.selectable_value(
                                        &mut self.selected_port,
                                        Some(id),
                                        desc.name,
                                    );
                                }
                            });
                    });
                }
                if let Some(port) = self.selected_port {
                    let mut policy = self.candidate.port(port);
                    let mut cdp = !policy.cdp_disabled;
                    let mut tx = policy.lldp.sends();
                    let mut rx = policy.lldp.receives();
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut cdp, tr(Text::DiscoveryCdpPort));
                        ui.checkbox(&mut tx, tr(Text::DiscoveryLldpSend));
                        ui.checkbox(&mut rx, tr(Text::DiscoveryLldpReceive));
                    });
                    policy.cdp_disabled = !cdp;
                    policy.lldp = match (tx, rx) {
                        (true, true) => Direction::Both,
                        (true, false) => Direction::Transmit,
                        (false, true) => Direction::Receive,
                        (false, false) => Direction::Off,
                    };
                    self.candidate.set_port(port, policy);
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        powered && !stale && self.dirty(),
                        egui::Button::new(tr(Text::ConfigApply)),
                    )
                    .clicked()
                {
                    self.rejected = !self.apply(workspace, node);
                }
                if ui
                    .add_enabled(
                        stale || self.dirty(),
                        egui::Button::new(tr(Text::AggDiscard)),
                    )
                    .clicked()
                {
                    self.reset(current);
                }
            });
            if self.rejected {
                ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
            }
        });
    }
}

const PREVIEW_SECONDS: u64 = 15;
type Run = Result<Session, Error>;

#[derive(Default)]
pub(super) struct Monitor {
    ready: Option<Session>,
    pending: Option<Receiver<Run>>,
    requested_revision: u64,
    failed: bool,
}

impl Monitor {
    pub(super) fn poll(&mut self, revision: u64) {
        let fresh = revision == self.requested_revision;
        if !fresh {
            self.ready = None;
            self.failed = false;
        }
        let Some(pending) = &self.pending else { return };
        match pending.try_recv() {
            Err(TryRecvError::Empty) => (),
            Ok(Ok(session)) if fresh => {
                self.pending = None;
                self.ready = Some(session);
            }
            _ => {
                self.pending = None;
                self.failed = fresh;
            }
        }
    }

    fn start(&mut self, revision: u64, project: Project) {
        if self.pending.is_some() {
            return;
        }
        let (send, receive) = mpsc::sync_channel(1);
        self.requested_revision = revision;
        self.ready = None;
        self.failed = false;
        let worker = std::thread::Builder::new()
            .name("netlab-discovery-preview".into())
            .spawn(move || {
                let _ = send.send(Session::new(&project).and_then(|mut session| {
                    session.advance(Tick(
                        (PREVIEW_SECONDS * 1_000_000).div_ceil(MICROS_PER_TICK),
                    ))?;
                    Ok(session)
                }));
            });
        if worker.is_ok() {
            self.pending = Some(receive);
        } else {
            self.failed = true;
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
        let tr = |key| locale.get(key);
        ui.separator();
        ui.strong(tr(Text::DiscoveryPreview));
        ui.weak(tr(Text::DiscoveryHint));
        let enabled = workspace.topology.powered(node) == Some(true)
            && workspace
                .topology
                .discovery(node, false)
                .is_some_and(|config| config.cdp_enabled || config.lldp_enabled);
        if !enabled {
            ui.label(tr(Text::DiscoveryEnableFirst));
            return;
        }
        if ui
            .add_enabled(
                self.pending.is_none(),
                egui::Button::new(tr(Text::DiscoveryCheck)),
            )
            .clicked()
        {
            self.start(workspace.revision, workspace.topology.clone());
        }
        if self.pending.is_some() {
            ui.label(tr(Text::DiscoveryBusy));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(40));
        }
        if self.failed {
            ui.colored_label(ui.visuals().error_fg_color, tr(Text::DiscoveryFailed));
        }
        let Some(session) = self.ready.as_ref() else {
            return;
        };
        let Some(ports) = session.project().node(node).map(|device| device.ports()) else {
            return;
        };
        let mut rows = session
            .neighbors()
            .filter(|row| row.local.node == node)
            .peekable();
        if rows.peek().is_none() {
            ui.label(tr(Text::DiscoveryNone));
        }
        for row in rows {
            let protocol = match row.protocol {
                Protocol::Cdp => "CDP",
                Protocol::Lldp => "LLDP",
            };
            let local = ports.get(row.local.port).map_or("—", |port| port.name);
            let remaining = (row.expires_at.0.saturating_sub(session.time().0) as u128
                * u128::from(MICROS_PER_TICK))
            .div_ceil(1_000_000);
            ui.horizontal_wrapped(|ui| {
                ui.strong(protocol);
                ui.monospace(local);
                ui.label(format!("→ {} #{}", row.peer_name, row.peer.node.get()));
                ui.monospace(row.peer_port);
                ui.weak(format!("{}: {remaining}", tr(Text::DiscoveryTtl)));
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Endpoint, EquipmentModel};
    use netlab_device_cli::Session as Cli;
    use netlab_topology::discovery::Port;
    use std::time::{Duration, Instant};

    #[test]
    fn draft_is_undoable_synced_and_stale_or_powered_off_never_writes() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let mut panel = Draft::default();
        panel.candidate.lldp_enabled = true;
        panel.candidate.set_port(
            0,
            Port {
                cdp_disabled: true,
                lldp: Direction::Receive,
            },
        );
        let undo = ws.undo.len();
        assert!(panel.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), undo + 1);
        assert!(ws.topology.discovery(node, true).is_none());
        let read = Cli::default()
            .execute(&mut ws.topology, node, "show lldp")
            .unwrap()
            .output;
        assert!(read.contains("FastEthernet0/1: receive only"));
        panel.candidate.cdp_enabled = true;
        assert!(ws.history(false));
        assert!(!panel.apply(&mut ws, node));
        assert!(ws.topology.discovery(node, false).is_none());
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.set_width(300.0);
                panel.show(ui, &mut ws, node, Locale::Ru);
            });
        });
        assert!(panel.candidate.cdp_enabled);
        panel.reset(Config::default());
        panel.candidate.cdp_enabled = true;
        ws.topology.set_power(node, false).unwrap();
        assert!(!panel.apply(&mut ws, node));
    }

    #[test]
    fn monitor_uses_engine_observations_and_discards_stale_results() {
        fn wait(monitor: &mut Monitor, version: u64) {
            let end = Instant::now() + Duration::from_secs(3);
            while monitor.pending.is_some() && Instant::now() < end {
                monitor.poll(version);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(monitor.pending.is_none());
            assert!(!monitor.failed);
        }
        let mut ws = Workspace::new();
        let [a, b] = [Direction::Transmit, Direction::Receive].map(|lldp| {
            assert!(ws.add_model(EquipmentModel::Switch2960));
            let node = ws.selected.unwrap();
            let mut cfg = Config::default();
            cfg.lldp_enabled = true;
            cfg.set_port(
                0,
                Port {
                    cdp_disabled: false,
                    lldp,
                },
            );
            ws.topology.set_running_discovery(node, cfg).unwrap();
            node
        });
        assert!(ws.change(Change::Connect {
            a: Endpoint { node: a, port: 0 },
            b: Endpoint { node: b, port: 0 },
            cable: None,
        }));
        let original = ws.topology.clone();
        let mut monitor = Monitor::default();
        monitor.start(ws.revision, original.clone());
        wait(&mut monitor, ws.revision);
        let result = monitor.ready.as_ref().unwrap();
        let neighbors: Vec<_> = result.neighbors().collect();
        assert_eq!(neighbors.len(), 1);
        assert_eq!((neighbors[0].local.node, neighbors[0].peer.node), (b, a));
        assert_eq!(neighbors[0].protocol, Protocol::Lldp);
        assert_eq!(neighbors[0].peer_port, "FastEthernet0/1");
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(300.0);
                    monitor.show(ui, &ws, b, locale);
                });
            });
        }
        assert_eq!(ws.topology, original);
        monitor.start(ws.revision, original);
        assert!(ws.history(false));
        wait(&mut monitor, ws.revision);
        assert!(monitor.ready.is_none());
    }
}
