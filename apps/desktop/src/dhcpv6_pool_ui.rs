use crate::{Endpoint, Locale, Text, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::ipv6::{DhcpPool, Network, is_unicast};
use std::net::Ipv6Addr;

#[derive(Default)]
pub(crate) struct PoolDraft {
    source: Option<DhcpPool>,
    enabled: bool,
    prefix: String,
    first: String,
    count: String,
    preferred: String,
    valid: String,
    cannot_apply: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Field {
    Prefix,
    First,
    Count,
    Preferred,
    Valid,
    Range,
}

impl Field {
    fn message(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Prefix => tr(
                "Enter a canonical IPv6 subnet, for example 2001:db8:20::/64.",
                "Введите IPv6-подсеть без битов хоста, например 2001:db8:20::/64.",
            ),
            Self::First => tr(
                "Enter a non-link-local IPv6 address inside the subnet.",
                "Введите IPv6-адрес из подсети, не из диапазона link-local.",
            ),
            Self::Count => tr(
                "The address count must be between 1 and 256.",
                "Количество адресов должно быть от 1 до 256.",
            ),
            Self::Preferred => tr(
                "Enter preferred seconds from zero up to the valid lifetime.",
                "Укажите предпочтительный срок в секундах от нуля до срока действия.",
            ),
            Self::Valid => tr(
                "The valid lifetime must be between 1 and 604800 seconds.",
                "Срок действия должен быть от 1 до 604800 секунд.",
            ),
            Self::Range => tr(
                "The whole range must fit the subnet and contain only usable addresses.",
                "Весь диапазон должен помещаться в подсеть и содержать только допустимые адреса.",
            ),
        }
    }
}

impl PoolDraft {
    fn load(&mut self, config: Option<DhcpPool>) {
        self.source = config;
        self.enabled = config.is_some();
        self.cannot_apply = false;
        if let Some(pool) = config {
            let subnet = pool.network();
            self.prefix = format!("{}/{}", subnet.address(), subnet.prefix());
            self.first = pool.first().to_string();
            self.count = pool.slots().to_string();
            self.preferred = pool.preferred_seconds().to_string();
            self.valid = pool.valid_seconds().to_string();
        } else {
            self.prefix.clear();
            self.first.clear();
            "16".clone_into(&mut self.count);
            "300".clone_into(&mut self.preferred);
            "600".clone_into(&mut self.valid);
        }
    }

    fn parse(&self) -> Result<Option<DhcpPool>, Field> {
        if !self.enabled {
            return Ok(None);
        }
        let (network, prefix) = self.prefix.trim().split_once('/').ok_or(Field::Prefix)?;
        let prefix: u8 = prefix.parse().map_err(|_| Field::Prefix)?;
        let network = Network::new(network.parse().map_err(|_| Field::Prefix)?, prefix)
            .filter(|_| prefix != 0)
            .ok_or(Field::Prefix)?;
        let first = self
            .first
            .trim()
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|addr| {
                network.contains(*addr) && is_unicast(*addr) && !addr.is_unicast_link_local()
            })
            .ok_or(Field::First)?;
        let count = self
            .count
            .trim()
            .parse()
            .ok()
            .filter(|count| (1..=DhcpPool::MAX_SLOTS).contains(count))
            .ok_or(Field::Count)?;
        let valid = self
            .valid
            .trim()
            .parse()
            .ok()
            .filter(|valid| (1..=DhcpPool::MAX_VALID_SECONDS).contains(valid))
            .ok_or(Field::Valid)?;
        let preferred = self
            .preferred
            .trim()
            .parse()
            .ok()
            .filter(|value| *value <= valid)
            .ok_or(Field::Preferred)?;
        DhcpPool::new(network, first, count, preferred, valid)
            .map(Some)
            .map_err(|_| Field::Range)
    }

    fn apply(&mut self, workspace: &mut Workspace, port: Endpoint) -> bool {
        let Ok(next) = self.parse() else { return false };
        if next == self.source {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_dhcpv6_pool(port, next)
            .is_err()
        {
            self.cannot_apply = true;
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(next);
        true
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        port: Endpoint,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let current = workspace.topology.dhcpv6_pool(port, false);
        if current != self.source || self.count.is_empty() && !self.enabled {
            self.load(current);
        }
        egui::CollapsingHeader::new(tr("DHCPv6 · address pool", "DHCPv6 · пул адресов"))
            .id_salt(("dhcpv6-pool", port.node.get(), port.port))
            .show(ui, |ui| {
                ui.label(tr(
                    "The server needs a link-local IPv6 address. DHCPv6 does not provide a gateway.",
                    "Серверу нужен локальный IPv6-адрес (link-local). DHCPv6 не выдаёт шлюз.",
                ));
                let mut changed = ui.checkbox(&mut self.enabled, tr("Enable address leases", "Включить выдачу адресов")).changed();
                if self.enabled {
                    for (title, value, limit, hint) in [
                        (tr("Subnet and prefix", "Подсеть и префикс"), &mut self.prefix, 49, "2001:db8:20::/64"),
                        (tr("First address", "Первый адрес"), &mut self.first, 45, "2001:db8:20::11"),
                        (tr("Address count", "Количество адресов"), &mut self.count, 3, "16"),
                        (tr("Preferred lifetime (seconds)", "Предпочтительный срок (секунды)"), &mut self.preferred, 6, "300"),
                        (tr("Valid lifetime (seconds)", "Срок действия (секунды)"), &mut self.valid, 6, "600"),
                    ] {
                        let caption = ui.label(title);
                        changed |= ui.add(egui::TextEdit::singleline(value).desired_width(200.0)
                            .char_limit(limit).hint_text(hint)).labelled_by(caption.id).changed();
                    }
                }
                if changed { self.cannot_apply = false; }
                let parsed = self.parse();
                if let Err(field) = parsed {
                    ui.colored_label(ui.visuals().error_fg_color, field.message(locale));
                }
                if self.cannot_apply {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "Could not apply the pool to this port.", "Не удалось применить пул на этом порту.",
                    ));
                }
                let has_edit = parsed.is_ok_and(|config| config != self.source);
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(has_edit, egui::Button::new(locale.get(Text::ConfigApply))).clicked() {
                        self.apply(workspace, port);
                    }
                    if ui.add_enabled(has_edit || parsed.is_err(), egui::Button::new(tr("Discard", "Отменить правки"))).clicked() {
                        self.load(self.source);
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    #[test]
    fn pool_form_validates_then_applies_one_undoable_running_change() {
        let mut project = Project::default();
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "DHCPv6".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let port = Endpoint { node, port: 0 };
        let mut workspace = Workspace::with_topology(project.clone()).unwrap();
        let mut draft = PoolDraft {
            enabled: true,
            prefix: "2001:db8:20::/120".into(),
            first: "2001:db8:21::fd".into(),
            count: "3".into(),
            preferred: "5".into(),
            valid: "10".into(),
            ..Default::default()
        };
        assert_eq!(draft.parse(), Err(Field::First));
        draft.first = "2001:db8:20::fd".into();
        draft.count = "4".into();
        assert_eq!(draft.parse(), Err(Field::Range));
        assert!(!draft.apply(&mut workspace, port));
        assert_eq!(workspace.topology, project);
        assert!(workspace.undo.is_empty());
        draft.count = "3".into();
        draft.preferred = "11".into();
        assert_eq!(draft.parse(), Err(Field::Preferred));
        draft.preferred = "5".into();
        let expected = draft.parse().unwrap().unwrap();
        assert!(draft.apply(&mut workspace, port));
        assert_eq!(workspace.undo.len(), 1);
        assert_eq!(workspace.topology.dhcpv6_pool(port, false), Some(expected));
        assert_eq!(workspace.topology.dhcpv6_pool(port, true), None);
        let file =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &workspace.topology)
                .unwrap();
        let reopened = netlab_project_format::read_from(file).unwrap().project;
        assert_eq!(reopened.dhcpv6_pool(port, false), Some(expected));
        assert!(workspace.history(false));
        assert!(workspace.topology.dhcpv6_pool(port, false).is_none());
        assert!(workspace.history(true));
        assert_eq!(workspace.topology.dhcpv6_pool(port, false), Some(expected));
        draft.enabled = false;
        assert!(draft.apply(&mut workspace, port));
        assert!(workspace.topology.dhcpv6_pool(port, false).is_none());
    }
}
