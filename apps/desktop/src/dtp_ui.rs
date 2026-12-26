use super::{
    Locale, Text, Workspace,
    vlan::{Admit, parse_allowed},
};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::dtp::Session;
use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;

use netlab_topology::{
    Endpoint, Medium, dtp,
    vlan::{Allowed, Id, Port},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Off,
    Offer,
    Auto,
    Desirable,
}

impl Mode {
    fn label(self) -> Text {
        match self {
            Self::Off => Text::DtpOff,
            Self::Offer => Text::DtpOffer,
            Self::Auto => Text::DtpAuto,
            Self::Desirable => Text::DtpDesirable,
        }
    }

    fn from_policy(policy: Option<&dtp::Port>) -> Self {
        match policy {
            None => Self::Off,
            Some(dtp::Port::OfferTrunk) => Self::Offer,
            Some(dtp::Port::Dynamic {
                mode: dtp::Mode::Auto,
                ..
            }) => Self::Auto,
            Some(dtp::Port::Dynamic {
                mode: dtp::Mode::Desirable,
                ..
            }) => Self::Desirable,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Fields {
    mode: Mode,
    native: u16,
    admit: Admit,
    ids: String,
}

impl Default for Fields {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            native: 1,
            admit: Admit::All,
            ids: String::new(),
        }
    }
}

impl Fields {
    fn from_policy(policy: Option<&dtp::Port>) -> Self {
        let mut fields = Self {
            mode: Mode::from_policy(policy),
            ..Self::default()
        };
        if let Some(dtp::Port::Dynamic {
            native, allowed, ..
        }) = policy
        {
            fields.native = (*native).into();
            let (admit, ids) = match allowed {
                Allowed::Except(ids) if ids.is_empty() => return fields,
                Allowed::Except(ids) => (Admit::Except, ids),
                Allowed::Only(ids) => (Admit::Only, ids),
            };
            fields.admit = admit;
            fields.ids = netlab_device_cli::vlan_list_text(ids);
        }
        fields
    }

    fn policy(&self) -> Option<Option<dtp::Port>> {
        Some(match self.mode {
            Mode::Off => None,
            Mode::Offer => Some(dtp::Port::OfferTrunk),
            mode => Some(dtp::Port::Dynamic {
                mode: if mode == Mode::Auto {
                    dtp::Mode::Auto
                } else {
                    dtp::Mode::Desirable
                },
                native: Id::new(self.native)?,
                allowed: parse_allowed(self.admit, &self.ids)?,
            }),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CheckKey {
    revision: u64,
    endpoint: Endpoint,
}

type ResultPeer = Result<Option<Endpoint>, netlab_packet_core::dtp::Error>;

#[derive(Default)]
struct Monitor {
    pending: Option<(CheckKey, mpsc::Receiver<ResultPeer>)>,
    ready: Option<(CheckKey, Option<ResultPeer>)>,
}

impl Monitor {
    fn poll(&mut self, current: CheckKey) {
        if self.ready.is_some_and(|(key, _)| key != current) {
            self.ready = None;
        }
        let Some((key, rx)) = &self.pending else {
            return;
        };
        let observed = match rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        let key = *key;
        self.pending = None;
        if key == current {
            self.ready = Some((key, observed));
        }
    }

    fn start(&mut self, key: CheckKey, workspace: &Workspace, ctx: egui::Context) {
        if self.pending.is_some() {
            return;
        }
        self.ready = None;
        let topology = workspace.topology.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let spawn = std::thread::Builder::new()
            .name("netlab-trunk-check".into())
            .spawn(move || {
                let _ = tx
                    .send(Session::preview(&topology).map(|view| view.settled_peer(key.endpoint)));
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
        target: Endpoint,
        locale: Locale,
        show_observed: bool,
        enabled: bool,
    ) {
        let key = CheckKey {
            revision: workspace.revision,
            endpoint: target,
        };
        self.poll(key);
        if !show_observed {
            return;
        }
        let tr = |key| locale.get(key);
        ui.separator();
        if ui
            .add_enabled(
                enabled && self.pending.is_none(),
                egui::Button::new(tr(Text::DtpCheck)),
            )
            .clicked()
        {
            self.start(key, workspace, ui.ctx().clone());
        }
        if self.pending.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(32));
        }
        if !enabled {
            ui.weak(tr(Text::DtpApplyFirst));
            return;
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|(started, _)| *started == key)
        {
            ui.label(tr(Text::DtpChecking));
            return;
        }
        match self.ready {
            Some((_, Some(Ok(Some(peer))))) => {
                let name = workspace.topology.node(peer.node).map(|node| {
                    (
                        node.name.as_str(),
                        node.ports()
                            .get(peer.port)
                            .map(|port| port.name)
                            .unwrap_or("—"),
                    )
                });
                if let Some((name, port)) = name {
                    ui.label(format!("{} {name} · {port}", tr(Text::DtpChecked)));
                }
            }
            Some((_, Some(Ok(None)))) => {
                ui.label(tr(Text::DtpNotSettled));
            }
            Some(_) => {
                ui.colored_label(ui.visuals().error_fg_color, tr(Text::DtpCheckFailed));
            }
            None => {
                ui.weak(tr(Text::DtpUnchecked));
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Draft {
    target: Option<Endpoint>,
    revision: u64,
    base: Fields,
    edited: Fields,
    rejected: bool,
    monitor: Monitor,
}

impl Draft {
    fn reset(&mut self, workspace: &Workspace, target: Endpoint) {
        let config = workspace.topology.dtp(target.node, false);
        self.target = Some(target);
        self.revision = workspace.revision;
        self.base = Fields::from_policy(config.and_then(|cfg| cfg.port(target.port)));
        self.edited = self.base.clone();
        self.rejected = false;
    }

    fn sync(&mut self, workspace: &Workspace, target: Endpoint) {
        if self.target != Some(target)
            || (self.revision != workspace.revision && self.edited == self.base)
        {
            self.reset(workspace, target);
        }
    }

    fn apply(&mut self, workspace: &mut Workspace, target: Endpoint) -> bool {
        if self.target != Some(target)
            || self.revision != workspace.revision
            || workspace.topology.powered(target.node) != Some(true)
            || !workspace
                .topology
                .node(target.node)
                .and_then(|node| node.ports().get(target.port))
                .is_some_and(|port| port.medium == Medium::Copper)
        {
            return false;
        }
        let Some(policy) = self.edited.policy() else {
            return false;
        };
        let mut config = workspace
            .topology
            .dtp(target.node, false)
            .cloned()
            .unwrap_or_default();
        config.set_port(target.port, policy);
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_dtp(target.node, config)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.reset(workspace, target);
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        target: Endpoint,
        locale: Locale,
    ) {
        self.sync(workspace, target);
        let tr = |key| locale.get(key);
        let startup = Mode::from_policy(
            workspace
                .topology
                .dtp(target.node, true)
                .and_then(|cfg| cfg.port(target.port)),
        );
        let vlan = workspace
            .topology
            .switch_vlan(target.node, false)
            .map(|cfg| cfg.port(target.port))
            .unwrap_or_default();
        let blocked = workspace
            .topology
            .aggregation(target.node, false)
            .is_some_and(|cfg| cfg.member(target.port).is_some())
            || workspace
                .topology
                .port_security(target.node, false)
                .is_some_and(|cfg| cfg.port(target.port).is_some());
        let stale = self.revision != workspace.revision;
        let enabled = workspace.topology.powered(target.node) == Some(true) && !blocked && !stale;
        ui.push_id(
            ("trunk-negotiation", target.node.get(), target.port),
            |ui| {
                egui::CollapsingHeader::new(tr(Text::DtpTitle))
                    .default_open(self.base.mode != Mode::Off)
                    .show(ui, |ui| {
                        ui.label(format!(
                            "{}: {}",
                            tr(Text::VlanCurrent),
                            tr(self.base.mode.label())
                        ));
                        ui.label(format!(
                            "{}: {}",
                            tr(Text::TreeStartup),
                            tr(startup.label())
                        ));
                        ui.weak(tr(Text::DtpHint));
                        if let Port::Access { id } = vlan {
                            ui.label(format!("{}: {}", tr(Text::DtpFallback), u16::from(id)));
                        }
                        if blocked {
                            ui.label(tr(Text::DtpBlocked));
                        }
                        if stale {
                            ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
                        }
                        ui.add_enabled_ui(enabled, |ui| {
                            let modes: &[Mode] = match vlan {
                                Port::Access { .. } => &[Mode::Off, Mode::Auto, Mode::Desirable],
                                Port::Trunk { .. } => &[Mode::Off, Mode::Offer],
                            };
                            egui::ComboBox::from_id_salt("mode")
                                .selected_text(tr(self.edited.mode.label()))
                                .show_ui(ui, |ui| {
                                    for &option in modes {
                                        ui.selectable_value(
                                            &mut self.edited.mode,
                                            option,
                                            tr(option.label()),
                                        );
                                    }
                                });
                            if matches!(self.edited.mode, Mode::Auto | Mode::Desirable) {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(tr(Text::VlanNative));
                                    ui.add(
                                        egui::DragValue::new(&mut self.edited.native)
                                            .range(1..=Id::MAX),
                                    );
                                });
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(tr(Text::VlanAllowed));
                                    for (choice, label) in [
                                        (Admit::All, Text::VlanAll),
                                        (Admit::Only, Text::VlanOnly),
                                        (Admit::Except, Text::VlanExcept),
                                    ] {
                                        ui.selectable_value(
                                            &mut self.edited.admit,
                                            choice,
                                            tr(label),
                                        );
                                    }
                                });
                                if self.edited.admit != Admit::All {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.edited.ids)
                                            .hint_text(tr(Text::VlanListHint))
                                            .char_limit(512),
                                    );
                                }
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            let dirty = self.edited != self.base;
                            if ui
                                .add_enabled(
                                    enabled && dirty,
                                    egui::Button::new(tr(Text::ConfigApply)),
                                )
                                .clicked()
                            {
                                self.rejected = !self.apply(workspace, target);
                            }
                            if ui
                                .add_enabled(
                                    dirty || stale,
                                    egui::Button::new(tr(Text::AggDiscard)),
                                )
                                .clicked()
                            {
                                self.reset(workspace, target);
                            }
                        });
                        let observing = self.base.mode != Mode::Off
                            && workspace.topology.powered(target.node) == Some(true)
                            && !blocked;
                        self.monitor.show(
                            ui,
                            workspace,
                            target,
                            locale,
                            observing,
                            enabled && self.edited == self.base,
                        );
                        if self.rejected {
                            ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
                        }
                    });
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use std::io::Cursor;

    #[test]
    fn dtp_monitor_accepts_only_the_current_port_and_revision() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let node = ws.selected.unwrap();
        let target = Endpoint { node, port: 0 };
        let spare = Endpoint { node, port: 1 };
        let first = CheckKey {
            revision: ws.revision,
            endpoint: target,
        };
        let other_port = CheckKey {
            endpoint: spare,
            ..first
        };
        let changed = CheckKey {
            revision: ws.revision.wrapping_add(1),
            ..first
        };
        let mut monitor = Monitor::default();
        for (requested, current) in [(first, other_port), (first, changed)] {
            let (tx, rx) = mpsc::sync_channel(1);
            monitor.pending = Some((requested, rx));
            monitor.poll(current);
            assert!(monitor.ready.is_none());
            tx.send(Ok(Some(spare))).unwrap();
            monitor.poll(current);
            assert!(monitor.pending.is_none());
            assert!(monitor.ready.is_none());
        }
        let (tx, rx) = mpsc::sync_channel(1);
        monitor.pending = Some((first, rx));
        tx.send(Ok(None)).unwrap();
        monitor.poll(first);
        assert!(matches!(monitor.ready, Some((key, Some(Ok(None)))) if key == first));
        monitor.poll(changed);
        assert!(monitor.ready.is_none());
    }

    #[test]
    fn dtp_narrow_panel_preserves_access_startup_and_undo() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let node = ws.selected.unwrap();
        let target = Endpoint { node, port: 0 };
        let spare = Endpoint { node, port: 1 };
        let seven = Id::new(7).unwrap();
        let mut vlans = netlab_topology::vlan::SwitchConfig::default();
        vlans.set_port(target.port, Port::Access { id: seven });
        ws.topology
            .set_running_switch_vlan(node, vlans.clone())
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();

        let mut form = Draft::default();
        form.sync(&ws, target);
        form.edited.mode = Mode::Desirable;
        form.edited.native = 7;
        form.edited.admit = Admit::Only;
        form.edited.ids = "7,12-9".into();
        assert!(!form.apply(&mut ws, target));
        form.edited.ids = "7,9-12".into();
        let revision = ws.revision;
        assert!(form.apply(&mut ws, target));
        assert_eq!(ws.revision, revision.wrapping_add(1));
        assert_eq!(ws.topology.switch_vlan(node, false), Some(&vlans));
        assert!(ws.topology.dtp(node, true).is_none());
        let configured = ws.topology.dtp(node, false).unwrap().clone();
        assert!(ws.history(false));
        assert!(ws.topology.dtp(node, false).is_none());
        assert!(ws.history(true));
        assert_eq!(ws.topology.dtp(node, false), Some(&configured));

        for locale in [Locale::Ru, Locale::En] {
            let context = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(178.0, 360.0),
                )),
                ..Default::default()
            };
            let output = context.run(input, |ctx| {
                egui::CentralPanel::default()
                    .show(ctx, |ui| form.show(ui, &mut ws, target, locale));
            });
            assert!(!output.shapes.is_empty());
            assert!(form.edited.mode == Mode::Desirable);
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let restored = netlab_project_format::read_from(bytes).unwrap().project;
        assert_eq!(restored.dtp(node, false), Some(&configured));
        assert!(restored.dtp(node, true).is_none());

        form.edited.mode = Mode::Off;
        let before = ws.topology.clone();
        ws.topology.set_power(node, false).unwrap();
        ws.record_if_changed(before);
        form.sync(&ws, target);
        assert!(form.edited.mode == Mode::Off);
        assert!(!form.apply(&mut ws, target));
        assert_eq!(ws.topology.dtp(node, false), Some(&configured));
        form.sync(&ws, spare);
        assert!(form.base.mode == Mode::Off);
        form.sync(&ws, target);
        assert!(form.base.mode == Mode::Desirable);

        let previous = ws.topology.clone();
        ws.topology.set_power(node, true).unwrap();
        ws.record_if_changed(previous);
        form.sync(&ws, target);
        form.edited.mode = Mode::Offer;
        assert!(
            !form.apply(&mut ws, target),
            "access must not become an offer"
        );
        assert_eq!(ws.topology.dtp(node, false), Some(&configured));
    }
}
