use crate::{Endpoint, Locale, Project, Tick, egui, pc};
use netlab_packet_core::ipv6::{
    DadOutcome, DirectError, SlaacError, SlaacSnapshot, bootstrap_slaac,
};
use netlab_simulation_core::MICROS_PER_TICK;

const MAX_HOSTS: usize = 64;
const STEP_SECONDS: u64 = 10;
const TICKS_PER_SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

pub(super) struct Runtime {
    now: Tick,
    snapshots: Vec<SlaacSnapshot>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            now: Tick(0),
            snapshots: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Problem {
    Limit,
    Acquire(SlaacError),
}

impl Runtime {
    pub(super) fn now(&self) -> Tick {
        self.now
    }

    pub(super) fn observe_time(&mut self, completed: Tick) {
        self.now = self.now.max(completed);
    }

    pub(super) fn timing(&self) -> (Tick, &[SlaacSnapshot]) {
        (self.now, &self.snapshots)
    }

    pub(super) fn active(&self, at: Endpoint) -> Option<(&SlaacSnapshot, Tick)> {
        self.snapshot(at).map(|row| (row, self.now))
    }

    pub(super) fn invalidate(&mut self) {
        self.snapshots.clear();
    }

    fn snapshot(&self, at: Endpoint) -> Option<&SlaacSnapshot> {
        self.snapshots.iter().find(|row| row.host() == at)
    }

    pub(super) fn acquire(&mut self, project: &Project, at: Endpoint) -> Result<(), Problem> {
        let index = self.snapshots.iter().position(|row| row.host() == at);
        if index.is_none() && self.snapshots.len() >= MAX_HOSTS {
            return Err(Problem::Limit);
        }
        let snapshot = match bootstrap_slaac(project, at, self.now) {
            Ok(value) => value,
            Err(error) => {
                if let Some(index) = index {
                    self.snapshots.remove(index);
                }
                return Err(Problem::Acquire(error));
            }
        };
        self.now = snapshot.completed();
        if let Some(index) = index {
            self.snapshots[index] = snapshot;
        } else {
            self.snapshots.push(snapshot);
        }
        Ok(())
    }

    pub(super) fn advance(&mut self) {
        self.now.0 = self.now.0.saturating_add(STEP_SECONDS * TICKS_PER_SECOND);
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        at: Endpoint,
        locale: Locale,
        dirty: bool,
        problem: &mut Option<Problem>,
    ) {
        let tr = |en, ru| if locale == Locale::Ru { ru } else { en };
        ui.separator();
        ui.label(tr("Active automatic IPv6", "Полученные настройки IPv6"));
        let has_snapshot = self.snapshot(at).is_some();
        let action = if has_snapshot {
            tr("Refresh", "Обновить")
        } else {
            tr("Acquire now", "Получить сейчас")
        };
        if ui.add_enabled(!dirty, egui::Button::new(action)).clicked() {
            *problem = self.acquire(project, at).err();
        }
        if dirty {
            ui.weak(tr(
                "Apply or discard your edits first.",
                "Сначала примените или отмените изменения.",
            ));
        }
        if let Some(problem) = problem {
            let detail = match problem {
                Problem::Limit => tr(
                    "This simulation already has 64 automatic IPv6 hosts.",
                    "В симуляции уже 64 узла с автоматически полученным IPv6.",
                ),
                Problem::Acquire(SlaacError::LinkLocalConflict(DadOutcome::Duplicate {
                    ..
                })) => tr(
                    "The link-local address is already in use.",
                    "Локальный адрес канала уже занят.",
                ),
                Problem::Acquire(SlaacError::LinkLocalConflict(_)) => tr(
                    "Could not verify that the link-local address is available.",
                    "Не удалось проверить, свободен ли локальный адрес канала.",
                ),
                Problem::Acquire(SlaacError::Transport(DirectError::Link(_))) => tr(
                    "Connect and enable the Ethernet port first.",
                    "Сначала подключите и включите Ethernet-порт.",
                ),
                Problem::Acquire(_) => tr(
                    "The virtual network did not complete discovery.",
                    "Не удалось завершить обнаружение в виртуальной сети.",
                ),
            };
            ui.colored_label(ui.visuals().error_fg_color, detail);
        }
        let Some(row) = self.snapshot(at) else {
            if problem.is_none() {
                ui.weak(tr(
                    "No addresses acquired yet.",
                    "Автоматические адреса ещё не получены.",
                ));
            }
            return;
        };
        let empty = tr("not available", "нет");
        ui.label(format!(
            "{}: {}",
            tr("Link-local", "Локальный адрес канала"),
            pc::format_ipv6(Some(row.link_local())),
        ));
        let address = pc::format_ipv6(row.address_at(self.now));
        ui.label(format!(
            "{}: {}",
            tr("Unicast address", "Unicast-адрес"),
            if address.is_empty() { empty } else { &address },
        ));
        ui.label(format!(
            "{}: {}",
            tr("Default gateway", "Основной шлюз"),
            row.default_router_at(self.now)
                .map_or_else(|| empty.to_owned(), |ip| ip.to_string()),
        ));
        if row.discovery().routers.is_empty() {
            ui.weak(tr(
                "No router advertisements received.",
                "Объявлений от маршрутизаторов нет.",
            ));
        }
        let candidates = row.candidates();
        if candidates
            .iter()
            .any(|entry| matches!(entry.dad, DadOutcome::Duplicate { .. }))
        {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "A proposed address was already in use.",
                    "Один из предложенных адресов уже занят.",
                ),
            );
        }
        if candidates
            .iter()
            .any(|entry| entry.dad == DadOutcome::Inconclusive)
        {
            ui.weak(tr(
                "An address check was inconclusive.",
                "Не удалось проверить один из адресов.",
            ));
        }
        if candidates
            .iter()
            .any(|entry| entry.valid_until.is_some_and(|until| until <= self.now))
        {
            ui.weak(tr(
                "An automatic address expired.",
                "Срок действия автоматического адреса истёк.",
            ));
        }
        ui.weak(tr(
            "Virtual time here controls IPv6 address and gateway lifetimes only.",
            "Это виртуальное время влияет только на сроки действия адресов и шлюзов IPv6.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Workspace};
    use netlab_topology::{
        Command, Medium,
        ipv6::{Address, AdvertisedPrefix, Discovery, Interface, Network},
    };

    #[test]
    fn acquisition_expires_and_is_cleared_on_undo_or_open() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let host = Endpoint {
            node: ws.selected.unwrap(),
            port: 0,
        };
        assert!(ws.add(Kind::Router));
        let router = Endpoint {
            node: ws.selected.unwrap(),
            port: 0,
        };
        let set_auto = Some(Discovery::Automatic {});
        ws.topology
            .set_running_ipv6_discovery(host, set_auto)
            .unwrap();
        assert!(matches!(
            ws.ipv6_host.acquire(&ws.topology, host),
            Err(Problem::Acquire(SlaacError::Transport(DirectError::Link(
                _
            ))))
        ));
        assert!(ws.change(Command::Connect {
            a: host,
            b: router,
            cable: Some(Medium::Copper)
        }));
        ws.topology
            .set_running_interface_ipv6(
                router,
                Interface::new(None, Address::new("fe80::1".parse().unwrap(), 64)),
            )
            .unwrap();
        let initial = ws.topology.clone();
        ws.topology
            .set_running_ipv6_discovery(
                router,
                Some(Discovery::Advertise {
                    router_lifetime_seconds: 4,
                    prefix: Some(AdvertisedPrefix {
                        network: Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
                        on_link: true,
                        autonomous: true,
                        valid_seconds: 8,
                        preferred_seconds: 4,
                    }),
                }),
            )
            .unwrap();
        ws.record_if_changed(initial);
        let before = ws.topology.clone();
        let revision = ws.revision;
        ws.ipv6_host.acquire(&ws.topology, host).unwrap();
        let now = ws.ipv6_host.now;
        let found = ws.ipv6_host.snapshot(host).unwrap();
        assert!(found.address_at(now).is_some());
        assert_eq!(
            found.default_router_at(now),
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(ws.topology, before);
        assert_eq!(ws.revision, revision);
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let reopened =
            Workspace::with_topology(netlab_project_format::read_from(archive).unwrap().project)
                .unwrap();
        assert_eq!(reopened.topology, before);
        assert!(reopened.ipv6_host.snapshot(host).is_none());
        ws.ipv6_host.advance();
        let elapsed = ws.ipv6_host.now;
        assert!(elapsed > now);
        let found = ws.ipv6_host.snapshot(host).unwrap();
        assert!(found.address_at(elapsed).is_none());
        assert!(found.default_router_at(elapsed).is_none());
        ws.ipv6_host.acquire(&ws.topology, host).unwrap();
        assert_eq!(ws.ipv6_host.snapshots.len(), 1);
        assert!(ws.history(false));
        assert!(ws.ipv6_host.snapshot(host).is_none());
        assert!(ws.history(true));
        assert!(ws.ipv6_host.snapshot(host).is_none());
    }
}
