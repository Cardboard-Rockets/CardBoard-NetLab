use super::{Endpoint, Locale, Text, Tick, Workspace};
use eframe::egui;
use netlab_packet_core::aggregation::{Blocked, Error, PortState, Session};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::{NodeId, Project};
use std::sync::mpsc::{self, Receiver, TryRecvError};

const STEP_SECONDS: u64 = 25;
const STEP_TICKS: u64 = (STEP_SECONDS * 1_000_000).div_ceil(MICROS_PER_TICK);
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

    fn launch(&mut self, revision: u64, work: impl FnOnce() -> Run + Send + 'static) {
        if self.pending.is_some() {
            return;
        }
        let (send, receive) = mpsc::sync_channel(1);
        self.requested_revision = revision;
        self.ready = None;
        self.failed = false;
        match std::thread::Builder::new()
            .name("netlab-aggregation-preview".into())
            .spawn(move || {
                let _ = send.send(work());
            }) {
            Ok(_) => self.pending = Some(receive),
            Err(_) => self.failed = true,
        }
    }

    fn start(&mut self, revision: u64, snapshot: Project) {
        self.launch(revision, move || Session::new(&snapshot));
    }

    fn advance(&mut self) {
        if let Some(mut session) = self.ready.take() {
            self.launch(self.requested_revision, move || {
                session.advance(Tick(STEP_TICKS))?;
                Ok(session)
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
        if workspace.topology.aggregation(node, false).is_none() {
            return;
        }
        let tr = |key| locale.get(key);
        ui.separator();
        ui.strong(tr(Text::AggPreview));
        ui.weak(tr(Text::AggPreviewHint));
        let busy = self.pending.is_some();
        let cold = self
            .ready
            .as_ref()
            .is_some_and(|session| session.time() == Tick(0));
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new(tr(Text::TreeStart)))
                .clicked()
            {
                self.start(workspace.revision, workspace.topology.clone());
            }
            if ui
                .add_enabled(
                    !busy && cold,
                    egui::Button::new(format!("{} {STEP_SECONDS}", tr(Text::AggAdvance))),
                )
                .clicked()
            {
                self.advance();
            }
        });
        if self.pending.is_some() {
            ui.label(tr(Text::TreeBusy));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(40));
        }
        if self.failed {
            ui.colored_label(ui.visuals().error_fg_color, tr(Text::AggFailed));
        }
        let Some(session) = self.ready.as_ref() else {
            return;
        };
        let sec = session.time().0 as f64 * MICROS_PER_TICK as f64 / 1e6;
        ui.label(format!("{}: {sec:.1}", tr(Text::TreeTime)));
        let Some(ports) = session.project().node(node).map(|d| d.ports()) else {
            return;
        };
        let Some(config) = session.project().aggregation(node, false) else {
            return;
        };
        for group in config.groups() {
            ui.strong(format!("Po{}", u8::from(group.id())));
            for &port in group.members() {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(ports.get(port).map_or("—", |d| d.name));
                    ui.label(tr(status(session, Endpoint { node, port })));
                });
            }
        }
    }
}

fn status(session: &Session, endpoint: Endpoint) -> Text {
    match session.port(endpoint) {
        Some(PortState::Candidate(_)) if session.active(endpoint).is_some() => Text::AggActive,
        Some(PortState::Candidate(_)) => Text::AggPending,
        Some(PortState::Blocked(reason)) => match reason {
            Blocked::NoLink => Text::AggNoLink,
            Blocked::LinkDown => Text::AggDown,
            Blocked::MissingPeerGroup => Text::AggPeerUngrouped,
            Blocked::SplitPartners => Text::AggSplitPartners,
            Blocked::ModeMismatch => Text::AggModeMismatch,
            Blocked::NoInitiator => Text::AggNoInitiator,
            Blocked::HalfDuplex => Text::AggHalfDuplex,
            Blocked::VlanMismatch => Text::AggVlanMismatch,
            Blocked::LinkProfileMismatch => Text::AggLinkMismatch,
        },
        None => Text::AggUnavailableStatus,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, EquipmentModel};
    use netlab_topology::{
        Medium,
        aggregation::{Config, Group, Id, Mode},
    };
    use std::time::{Duration, Instant};

    fn wait(monitor: &mut Monitor, revision: u64) {
        let end = Instant::now() + Duration::from_secs(3);
        while monitor.pending.is_some() && Instant::now() < end {
            monitor.poll(revision);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(monitor.pending.is_none());
        assert!(!monitor.failed);
    }

    #[test]
    fn snapshot_shows_pending_active_and_mismatch_then_drops_stale_worker() {
        let mut ws = Workspace::new();
        let [a, b] = [Mode::LacpActive, Mode::LacpPassive].map(|mode| {
            assert!(ws.add_model(EquipmentModel::Switch2960));
            let node = ws.selected.unwrap();
            let mut cfg = Config::default();
            for (id, mode, port) in [
                (1, mode, 0),
                (2, Mode::On, 1),
                (
                    3,
                    if mode == Mode::LacpActive {
                        Mode::On
                    } else {
                        Mode::PagpDesirable
                    },
                    2,
                ),
            ] {
                cfg.set(Group::new(Id::new(id).unwrap(), mode, vec![port]).unwrap())
                    .unwrap();
            }
            if mode == Mode::LacpActive {
                cfg.set(Group::new(Id::new(4).unwrap(), Mode::On, vec![3]).unwrap())
                    .unwrap();
            }
            ws.topology.set_running_aggregation(node, cfg).unwrap();
            node
        });
        let ep = |node, port| Endpoint { node, port };
        for port in 0..3 {
            assert!(ws.change(Change::Connect {
                a: ep(a, port),
                b: ep(b, port),
                cable: Some(Medium::Copper)
            }));
        }
        let original = ws.topology.clone();
        let revision = ws.revision;
        let mut monitor = Monitor::default();
        monitor.start(revision, original.clone());
        wait(&mut monitor, revision);
        let cold = monitor.ready.as_ref().unwrap();
        assert!(matches!(status(cold, ep(a, 0)), Text::AggPending));
        assert!(matches!(status(cold, ep(a, 1)), Text::AggActive));
        assert!(matches!(status(cold, ep(a, 2)), Text::AggModeMismatch));
        assert!(matches!(status(cold, ep(a, 3)), Text::AggNoLink));
        monitor.advance();
        wait(&mut monitor, revision);
        let converged = monitor.ready.as_ref().unwrap();
        assert_eq!(converged.time(), Tick(STEP_TICKS));
        assert!(matches!(status(converged, ep(a, 0)), Text::AggActive));
        assert!(matches!(status(converged, ep(b, 2)), Text::AggModeMismatch));
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(300.0);
                    monitor.show(ui, &ws, a, locale);
                });
            });
        }
        assert_eq!(ws.topology, original);
        assert_eq!(ws.revision, revision);
        monitor.start(revision, original);
        assert!(ws.history(false));
        wait(&mut monitor, ws.revision);
        assert!(monitor.ready.is_none());
    }
}
