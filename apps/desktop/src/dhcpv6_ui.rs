use crate::{Endpoint, Locale, Workspace, egui, link_state_label, services::label};
use netlab_packet_core::ipv6::{DirectError, InformationError, InformationReply, SlaacError};
use std::sync::mpsc::{self, TryRecvError};

type Key = (u64, Endpoint);
type Replies = Result<Vec<InformationReply>, InformationError>;

#[derive(Default)]
pub(crate) struct Client {
    pending: Option<(Key, mpsc::Receiver<Replies>)>,
    outcome: Option<(Key, Option<Replies>)>,
}

impl Client {
    fn poll(&mut self, current: Key) {
        if self
            .outcome
            .as_ref()
            .is_some_and(|(key, _)| *key != current)
        {
            self.outcome = None;
        }
        let Some((key, rx)) = &self.pending else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(value) => Some(value),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        if *key == current {
            self.outcome = Some((*key, result));
        }
        self.pending = None;
    }

    fn start(&mut self, workspace: &Workspace, key: Key, ctx: &egui::Context) {
        let project = workspace.topology.clone();
        let (_, endpoint) = key;
        let (send, receive) = mpsc::sync_channel(1);
        let ctx = ctx.clone();
        let spawn = std::thread::Builder::new()
            .name("netlab-dhcpv6-information".into())
            .spawn(move || {
                let result = netlab_packet_core::ipv6::request_configured_ipv6_information(
                    &project,
                    endpoint,
                    [0, 0, 1],
                )
                .map(|report| report.replies);
                let _ = send.send(result);
                ctx.request_repaint();
            });
        self.outcome = None;
        if spawn.is_ok() {
            self.pending = Some((key, receive));
        } else {
            self.outcome = Some((key, None));
        }
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        port: Endpoint,
        locale: Locale,
        dirty: bool,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let key = (workspace.revision, port);
        self.poll(key);
        ui.separator();
        let button = ui.add_enabled(
            !dirty && self.pending.is_none(),
            egui::Button::new(tr("Request DNS over DHCPv6", "Запросить DNS по DHCPv6")),
        );
        if dirty {
            button.on_disabled_hover_text(tr(
                "Apply IPv6 changes first.",
                "Сначала примените настройки IPv6.",
            ));
            return;
        }
        if button.clicked() {
            self.start(workspace, key, ui.ctx());
        }
        if self.pending.is_some() {
            ui.weak(tr(
                "Waiting for a virtual reply…",
                "Ожидаем виртуальный ответ…",
            ));
            return;
        }
        let Some((_, outcome)) = &self.outcome else {
            return;
        };
        match outcome {
            Some(Ok(replies)) if replies.is_empty() => {
                ui.label(tr(
                    "No reply. Check the server’s link-local address, DNS service and VLAN.",
                    "Нет ответа. Проверьте локальный IPv6-адрес сервера, службу DNS и VLAN.",
                ));
            }
            Some(Ok(replies)) => {
                for reply in replies {
                    let name = workspace.topology.node(reply.server.node).map_or(
                        tr("Virtual server", "Виртуальный сервер"),
                        |node| &node.name,
                    );
                    ui.label(format!("{name} · {}", reply.source));
                    for address in &reply.resolvers {
                        ui.monospace(address.to_string());
                    }
                }
                ui.weak(tr(
                    "Virtual DNS only. The client’s address and gateway did not change.",
                    "DNS только в симуляторе. Адрес и шлюз клиента не изменились.",
                ));
            }
            _ => {
                let message = match outcome {
                    Some(Err(InformationError::Transport(DirectError::Link(state)))) => {
                        locale.get(link_state_label(*state))
                    }
                    Some(Err(InformationError::Discovery(SlaacError::LinkLocalConflict(_)))) => tr(
                        "The automatic link-local address failed its duplicate check.",
                        "Автоматический локальный IPv6-адрес не прошёл проверку на дубликаты.",
                    ),
                    Some(Err(InformationError::Discovery(SlaacError::Transport(
                        DirectError::InvalidAddress | DirectError::UnsupportedEndpoint,
                    )))) => tr(
                        "Set a link-local address or turn on automatic IPv6.",
                        "Укажите локальный IPv6-адрес или включите автонастройку IPv6.",
                    ),
                    _ => tr(
                        "Could not complete the virtual DHCPv6 request.",
                        "Не удалось выполнить виртуальный запрос DHCPv6.",
                    ),
                };
                ui.colored_label(ui.visuals().error_fg_color, message);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position, Profile, Project,
        ipv6::{Address, DhcpDns, Discovery, Interface},
    };

    #[test]
    fn read_only_client_displays_replies_and_drops_stale_worker_results() {
        let mut project = Project::default();
        let mut device = |name: &str, profile| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = device("PC", Profile::Computer);
        let server = device("DNS", Profile::Server);
        project
            .apply(Command::Connect {
                a: pc,
                b: server,
                cable: None,
            })
            .unwrap();
        project
            .set_running_ipv6_discovery(pc, Some(Discovery::Automatic {}))
            .unwrap();
        project
            .set_running_interface_ipv6(
                server,
                Interface::new(None, Address::new("fe80::2".parse().unwrap(), 64)),
            )
            .unwrap();
        let address = "2001:db8::53".parse().unwrap();
        project
            .set_running_dhcpv6_dns(server, Some(DhcpDns::new(vec![address]).unwrap()))
            .unwrap();

        let workspace = Workspace::with_topology(project.clone()).unwrap();
        let mut client = Client::default();
        let key = (workspace.revision, pc);
        client.start(&workspace, key, &egui::Context::default());
        let (_, rx) = client.pending.take().unwrap();
        let reply = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert_eq!(reply.as_ref().unwrap()[0].resolvers, [address]);
        assert_eq!(workspace.topology, project);

        for (next_key, keep) in [
            (key, true),
            ((key.0 + 1, pc), false),
            ((key.0, server), false),
        ] {
            let (send, receive) = mpsc::sync_channel(1);
            send.send(reply.clone()).unwrap();
            client.pending = Some((key, receive));
            client.poll(next_key);
            assert_eq!(client.outcome.is_some(), keep);
            assert!(client.pending.is_none());
        }
    }
}
