use crate::{Endpoint, Locale, Project, Tick, egui, services::label};
use netlab_packet_core::ipv6::{
    AddressActivation, AddressAssignment, AddressSession, CheckedAddress, CheckedAddressReport,
    RenewalReport, StatefulError,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        mpsc::{self, TryRecvError},
    },
};

const MAX_CLIENTS: usize = 64;

type Reply = Result<CheckedAddressReport, StatefulError>;
type Renewal = Result<RenewalReport, StatefulError>;
type Finished = (AddressSession, Outcome);

enum Outcome {
    Acquisition(Reply),
    Renewal(Renewal),
}

#[derive(Default)]
struct RenewedLease {
    confirmed: Option<CheckedAddress>,
    accepted: bool,
}

struct Job {
    revision: u64,
    host: Endpoint,
    renewing: bool,
    receive: mpsc::Receiver<Finished>,
}

#[derive(Default)]
pub(super) struct Runtime {
    session: Option<AddressSession>,
    pending: Option<Job>,
    results: BTreeMap<Endpoint, Option<Reply>>,
    renewals: BTreeMap<Endpoint, RenewedLease>,
    sequence: u32,
    problem: Option<(Endpoint, Problem)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Missing,
    Multiple,
    Limit,
    Busy,
    Setup,
    Worker,
}

impl Runtime {
    pub(super) fn lease_hints(&self, now: Tick) -> Vec<netlab_topology::lease_hints::Ipv6Hint> {
        self.live(now)
            .filter_map(|lease| {
                Some(netlab_topology::lease_hints::Ipv6Hint {
                    client: lease.endpoint(),
                    service: lease.server(),
                    address: lease.address_at(now)?,
                })
            })
            .collect()
    }

    /// The existing IPv6 UI has one active pool. Do not silently restore a
    /// hint from a different server or override a manual address.
    pub(super) fn restore_hints(
        &mut self,
        project: &Project,
        hints: &[netlab_topology::lease_hints::Ipv6Hint],
        clock: &mut crate::ipv6_host::Runtime,
    ) {
        let mut pools = project.active_dhcpv6_pools();
        let Some((server, _)) = pools.next() else {
            return;
        };
        if pools.next().is_some() {
            return;
        }
        let Ok(mut session) = AddressSession::from_snapshot(Arc::new(project.clone()), server)
        else {
            return;
        };
        for hint in hints
            .iter()
            .filter(|hint| hint.service == server)
            .take(MAX_CLIENTS)
        {
            if project
                .interface_ipv6(hint.client, false)
                .is_some_and(|interface| interface.unicast().is_some())
            {
                continue;
            }
            if project.link_state(hint.client) != Some(netlab_topology::LinkState::Up) {
                continue;
            }
            self.sequence = self.sequence.wrapping_add(2) & 0x00ff_ffff;
            let xid = |value: u32| {
                let [_, a, b, c] = value.to_be_bytes();
                [a, b, c]
            };
            let Ok(report) = session.request_checked_preferred(
                hint.client,
                0,
                xid(self.sequence),
                xid(self.sequence.wrapping_add(1)),
                Some(hint.address),
            ) else {
                continue;
            };
            if matches!(report.activation,AddressActivation::Ready(addr) if addr.address_at(report.completed)==Some(hint.address))
            {
                self.results.insert(hint.client, Some(Ok(report)));
            }
        }
        clock.observe_time(session.now());
        if !self.results.is_empty() {
            self.session = Some(session);
        }
    }

    pub(super) fn invalidate(&mut self) {
        self.session = None;
        self.results.clear();
        self.renewals.clear();
        self.problem = None;
    }

    pub(super) fn poll(&mut self, revision: u64, clock: &mut crate::ipv6_host::Runtime) {
        let Some(job) = &self.pending else {
            return;
        };
        let finished = match job.receive.try_recv() {
            Ok(value) => Some(value),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        let (expected, host, renewing) = (job.revision, job.host, job.renewing);
        self.pending = None;
        if revision != expected {
            return;
        }
        let outcome = finished.map(|(session, result)| {
            clock.observe_time(session.now());
            self.session = Some(session);
            result
        });
        if renewing {
            let at = clock.now();
            let confirmed = match outcome {
                Some(Outcome::Renewal(Ok(report))) => report
                    .address
                    .filter(|lease| lease.address_at(at).is_some()),
                _ => None,
            };
            let renewal = self.renewals.entry(host).or_default();
            renewal.accepted = confirmed.is_some();
            if let Some(confirmed) = confirmed {
                renewal.confirmed = Some(confirmed);
            }
        } else {
            let reply = match outcome {
                Some(Outcome::Acquisition(reply)) => Some(reply),
                _ => None,
            };
            self.results.insert(host, reply);
        }
    }

    fn start(
        &mut self,
        project: &Project,
        revision: u64,
        host: Endpoint,
        ctx: &egui::Context,
        now: Tick,
    ) -> Result<(), Problem> {
        if self.pending.is_some() {
            return Err(Problem::Busy);
        }
        if self.results.len() >= MAX_CLIENTS && !self.results.contains_key(&host) {
            return Err(Problem::Limit);
        }
        let current = self.lease(host, now);
        let mut session = if let Some(session) = self.session.take() {
            session
        } else {
            let mut pools = project.active_dhcpv6_pools();
            let (server, _) = pools.next().ok_or(Problem::Missing)?;
            if pools.next().is_some() {
                return Err(Problem::Multiple);
            }
            AddressSession::from_snapshot(Arc::new(project.clone()), server)
                .map_err(|_| Problem::Setup)?
        };
        if session.advance(now.max(session.now())).is_err() {
            self.session = Some(session);
            return Err(Problem::Setup);
        }
        let (send, receive) = mpsc::sync_channel(1);
        // Keep ownership outside the closure until the thread is actually running,
        // so an OS thread-creation error does not drop active virtual leases.
        let (open, input) = mpsc::sync_channel::<AddressSession>(1);
        self.sequence = self.sequence.wrapping_add(2) & 0x00ff_ffff;
        let xid = |value: u32| {
            let [_, a, b, c] = value.to_be_bytes();
            [a, b, c]
        };
        let solicit = xid(self.sequence);
        let request = xid(self.sequence.wrapping_add(1));
        let ctx = ctx.clone();
        let launch = std::thread::Builder::new()
            .name("netlab-dhcpv6-address".into())
            .spawn(move || {
                if let Ok(mut session) = input.recv() {
                    let result = match current {
                        Some(lease) => Outcome::Renewal(session.renew_checked(lease, request)),
                        None => {
                            Outcome::Acquisition(session.request_checked(host, 0, solicit, request))
                        }
                    };
                    let _ = send.send((session, result));
                    ctx.request_repaint();
                }
            });
        if launch.is_err() {
            self.session = Some(session);
            return Err(Problem::Worker);
        }
        if let Err(failed) = open.send(session) {
            self.session = Some(failed.0);
            return Err(Problem::Worker);
        }
        if current.is_none() {
            self.results.remove(&host);
            self.renewals.remove(&host);
        }
        self.pending = Some(Job {
            revision,
            host,
            renewing: current.is_some(),
            receive,
        });
        Ok(())
    }

    pub(super) fn has_observations(&self) -> bool {
        !self.results.is_empty()
    }

    pub(super) fn lease(&self, host: Endpoint, now: Tick) -> Option<CheckedAddress> {
        let reply = self.results.get(&host)?.as_ref()?.as_ref().ok()?;
        let AddressActivation::Ready(addr) = reply.activation else {
            return None;
        };
        let observed = self
            .renewals
            .get(&host)
            .and_then(|row| row.confirmed)
            .unwrap_or(addr);
        observed.address_at(now).map(|_| observed)
    }

    pub(super) fn live(&self, now: Tick) -> impl Iterator<Item = CheckedAddress> + '_ {
        self.results
            .keys()
            .filter_map(move |&host| self.lease(host, now))
    }

    fn active(&self, host: Endpoint, now: Tick) -> bool {
        self.lease(host, now).is_some()
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        input: (&Project, u64, Endpoint, Locale, bool),
        now: Tick,
    ) {
        let (project, revision, host, locale, dirty) = input;
        let tr = |en, ru| label(locale, en, ru);
        ui.separator();
        ui.label(tr("DHCPv6 address lease", "Аренда IPv6-адреса по DHCPv6"));
        if dirty {
            ui.weak(tr(
                "Apply or discard your edits first.",
                "Сначала примените или отмените изменения.",
            ));
            return;
        }
        if project
            .interface_ipv6(host, false)
            .is_some_and(|interface| interface.unicast().is_some())
        {
            ui.weak(tr(
                "The manually configured IPv6 address takes priority.",
                "Приоритет у IPv6-адреса, заданного вручную.",
            ));
            return;
        }
        let caption = if self.active(host, now) {
            tr("Renew IPv6 lease", "Продлить аренду IPv6")
        } else {
            tr("Request IPv6 address", "Запросить IPv6-адрес")
        };
        if ui
            .add_enabled(self.pending.is_none(), egui::Button::new(caption))
            .clicked()
        {
            self.problem = self
                .start(project, revision, host, ui.ctx(), now)
                .err()
                .map(|error| (host, error));
        }
        if let Some((_, problem)) = self.problem.filter(|(endpoint, _)| *endpoint == host) {
            // These are derived from the current revision, not network packets.
            let (en, ru) = match problem {
                Problem::Missing => (
                    "No address pool is configured.",
                    "Не настроен пул IPv6-адресов.",
                ),
                Problem::Multiple => (
                    "Use one configured address pool in this lab.",
                    "Для этой лабораторной используйте один настроенный пул адресов.",
                ),
                Problem::Limit => (
                    "This simulation already tracks 64 clients.",
                    "Симуляция уже отслеживает 64 клиента.",
                ),
                Problem::Setup => (
                    "Check the server’s link-local IPv6 address.",
                    "Проверьте локальный IPv6-адрес сервера.",
                ),
                Problem::Busy | Problem::Worker => (
                    "Could not start the request.",
                    "Не удалось запустить запрос.",
                ),
            };
            ui.label(tr(en, ru));
            return;
        }
        if self.pending.is_some() {
            ui.weak(tr(
                "A virtual request is in progress…",
                "Выполняется виртуальный запрос…",
            ));
        }
        if self.pending.is_none()
            && let Some(renewal) = self.renewals.get(&host)
        {
            if renewal.accepted && self.active(host, now) {
                ui.label(tr("Lease renewed.", "Аренда продлена."));
            } else if !renewal.accepted {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    tr(
                        "Renewal was not confirmed. Check the link and the DHCPv6 server.",
                        "Продление не подтверждено. Проверьте соединение и сервер DHCPv6.",
                    ),
                );
            }
        }
        let Some(result) = self.results.get(&host) else {
            if self.pending.is_none() {
                ui.weak(tr("No lease requested yet.", "Аренду ещё не запрашивали."));
            }
            return;
        };
        let Some(Ok(report)) = result else {
            ui.colored_label(ui.visuals().error_fg_color, tr(
                "No address acquired. Check the link and enable automatic IPv6 or enter a link-local address.",
                "Адрес не получен. Проверьте соединение и включите автонастройку IPv6 или укажите локальный адрес.",
            ));
            return;
        };
        let (en, ru) = match report.activation {
            AddressActivation::Ready(_) => {
                if let Some(addr) = self.lease(host, now)
                    && let Some(ip) = addr.address_at(now)
                {
                    ui.monospace(format!("{ip}/128"));
                    if addr.is_preferred_at(now) {
                        (
                            "Lease verified. DHCPv6 does not provide a gateway. Use router advertisements or a manually configured route.",
                            "Аренда проверена. DHCPv6 не выдаёт шлюз. Получите объявления маршрутизатора или настройте маршрут вручную.",
                        )
                    } else {
                        (
                            "Still valid, but no longer preferred.",
                            "Адрес ещё действителен, но больше не предпочтителен.",
                        )
                    }
                } else {
                    ("Lease expired.", "Срок аренды истёк.")
                }
            }
            AddressActivation::Expired => (
                "Lease expired before verification finished.",
                "Аренда истекла до окончания проверки.",
            ),
            AddressActivation::Duplicate => {
                ("Address is already in use.", "Адрес уже используется.")
            }
            AddressActivation::Inconclusive | AddressActivation::ProbeFailed(_) => (
                "Could not verify the address.",
                "Не удалось проверить адрес.",
            ),
            AddressActivation::NoLease => match report.exchange.result {
                AddressAssignment::NoAvailableAddress => (
                    "The pool has no available addresses.",
                    "В пуле нет свободных адресов.",
                ),
                _ => (
                    "No lease received. Check the connection and VLAN.",
                    "Аренда не получена. Проверьте подключение и VLAN.",
                ),
            },
        };
        ui.label(tr(en, ru));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Workspace;
    use netlab_topology::{
        Applied, Command, Position, Profile,
        ipv6::{Address, DhcpPool, Discovery, Interface, Network},
    };
    use std::{
        thread,
        time::{Duration, Instant},
    };

    fn lab() -> (Workspace, Endpoint, Endpoint) {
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
        let a = device("PC-A", Profile::Computer);
        let b = device("PC-B", Profile::Computer);
        let s = device("Server", Profile::Server);
        let sw = device("Switch", Profile::Switch);
        for (port, end) in (0u16..).zip([a, b, s]) {
            project
                .apply(Command::Connect {
                    a: end,
                    b: Endpoint { port, ..sw },
                    cable: None,
                })
                .unwrap();
        }
        for host in [a, b] {
            project
                .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
                .unwrap();
        }
        project
            .set_running_interface_ipv6(
                s,
                Interface::new(None, Address::new("fe80::30".parse().unwrap(), 64)),
            )
            .unwrap();
        let pool = DhcpPool::new(
            Network::new("2001:db8:40::".parse().unwrap(), 64).unwrap(),
            "2001:db8:40::1".parse().unwrap(),
            1,
            5,
            10,
        )
        .unwrap();
        project.set_running_dhcpv6_pool(s, Some(pool)).unwrap();
        (Workspace::with_topology(project).unwrap(), a, b)
    }

    fn finish(ws: &mut Workspace) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while ws.dhcpv6_leases.pending.is_some() {
            assert!(Instant::now() < deadline, "virtual worker did not finish");
            ws.dhcpv6_leases.poll(ws.revision, &mut ws.ipv6_host);
            thread::yield_now();
        }
    }

    #[test]
    fn checked_ipv6_address_is_revalidated_after_archive_reopen() {
        let (mut ws, client, _) = lab();
        let ctx = egui::Context::default();
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, client, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        let hints = ws.lease_hints();
        assert_eq!(hints.ipv6.len(), 1);
        let expected = hints.ipv6[0].address;
        let archive = netlab_project_format::write_with_lease_hints(
            std::io::Cursor::new(Vec::new()),
            &ws.topology,
            &hints,
        )
        .unwrap();
        let mut reopened =
            Workspace::with_opened(netlab_project_format::read_from(archive).unwrap()).unwrap();
        assert_eq!(
            reopened
                .dhcpv6_leases
                .lease(client, reopened.ipv6_host.now())
                .unwrap()
                .address_at(reopened.ipv6_host.now()),
            Some(expected)
        );
        assert!(!reopened.dirty);
        reopened
            .dhcpv6_leases
            .start(
                &reopened.topology,
                reopened.revision,
                client,
                &ctx,
                reopened.ipv6_host.now(),
            )
            .unwrap();
        finish(&mut reopened);
        assert_eq!(reopened.lease_hints().ipv6[0].address, expected);
        let mut modified = reopened.topology.clone();
        let global = Address::new("2001:db8:40::55".parse().unwrap(), 64);
        modified
            .set_running_interface_ipv6(
                client,
                Interface::new(global, Address::new("fe80::a".parse().unwrap(), 64)),
            )
            .unwrap();
        let archive = netlab_project_format::write_with_lease_hints(
            std::io::Cursor::new(Vec::new()),
            &modified,
            &hints,
        )
        .unwrap();
        let reopened =
            Workspace::with_opened(netlab_project_format::read_from(archive).unwrap()).unwrap();
        assert!(
            reopened
                .dhcpv6_leases
                .lease(client, reopened.ipv6_host.now())
                .is_none()
        );
        assert_eq!(
            reopened
                .topology
                .interface_ipv6(client, false)
                .unwrap()
                .unicast(),
            global
        );
    }

    #[test]
    fn desktop_commands_use_the_checked_lease_and_stop_after_expiry() {
        use crate::pc::ComputerDesktop;
        use netlab_topology::ipv6::HostGateway;
        let (original, host, peer) = lab();
        let mut project = original.topology;
        let old_link = project
            .links()
            .find(|(_, link)| link.ends.contains(&peer))
            .unwrap()
            .0;
        let switch_port = project
            .links()
            .find(|(id, _)| *id == old_link)
            .unwrap()
            .1
            .ends
            .into_iter()
            .find(|end| *end != peer)
            .unwrap();
        project.apply(Command::Disconnect(old_link)).unwrap();
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let left = Endpoint {
            node: router,
            port: 0,
        };
        let right = Endpoint {
            node: router,
            port: 1,
        };
        for (a, b) in [(left, switch_port), (right, peer)] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        let addr = |text: &str| Address::new(text.parse().unwrap(), 64);
        for (end, global, local) in [
            (host, None, addr("fe80::a")),
            (left, addr("2001:db8:40::ff"), addr("fe80::1")),
            (right, addr("2001:db8:41::ff"), addr("fe80::2")),
            (peer, addr("2001:db8:41::b"), addr("fe80::b")),
        ] {
            project
                .set_running_interface_ipv6(end, Interface::new(global, local))
                .unwrap();
        }
        for (end, via) in [(host, "fe80::1"), (peer, "fe80::2")] {
            project
                .set_running_ipv6_gateway(
                    end.node,
                    Some(HostGateway {
                        port: end.port,
                        next_hop: via.parse().unwrap(),
                    }),
                )
                .unwrap();
        }

        let mut ws = Workspace::with_topology(project.clone()).unwrap();
        let ctx = egui::Context::default();
        let mut one = ComputerDesktop::default();
        let mut two = ComputerDesktop::default();
        let outgoing = "ping -6 2001:db8:41::b";
        let incoming = "ping -6 2001:db8:40::1";
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, host, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(
            one.command(&mut ws, host.node, "ipconfig", Locale::En)
                .iter()
                .any(|line| line == "IPv6: 2001:db8:40::1/128 (DHCPv6)")
        );
        assert!(one.command(&mut ws, host.node, outgoing, Locale::En)[0].starts_with("Reply from"));
        let trace = one.command(&mut ws, host.node, "tracert -6 2001:db8:41::b", Locale::En);
        assert_eq!(trace.len(), 3, "{trace:?}");
        for (index, address) in [(0, "2001:db8:40::ff"), (1, "2001:db8:41::b")] {
            let fields: Vec<_> = trace[index].split_ascii_whitespace().collect();
            assert_eq!(fields.len(), 4, "{trace:?}");
            assert_eq!(fields[0].parse::<usize>().unwrap(), index + 1);
            assert!(fields[1].parse::<f64>().unwrap() > 0.0, "{trace:?}");
            assert_eq!(&fields[2..], ["ms", address]);
        }
        assert_eq!(trace[2], "Trace complete.");
        assert!(two.command(&mut ws, peer.node, incoming, Locale::En)[0].starts_with("Reply from"));

        ws.ipv6_host.advance();
        assert!(
            !one.command(&mut ws, host.node, "ipconfig", Locale::En)
                .iter()
                .any(|line| line.contains("DHCPv6"))
        );
        assert!(
            !one.command(&mut ws, host.node, outgoing, Locale::En)[0].starts_with("Reply from")
        );
        assert!(
            !two.command(&mut ws, peer.node, incoming, Locale::En)[0].starts_with("Reply from")
        );
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, host, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(one.command(&mut ws, host.node, outgoing, Locale::En)[0].starts_with("Reply from"));
        assert_eq!(ws.topology, project);

        ws.topology
            .set_running_interface_ipv6(
                host,
                Interface::new(addr("2001:db8:40::a"), addr("fe80::a")),
            )
            .unwrap();
        ws.record_if_changed(project);
        let config = one.command(&mut ws, host.node, "ipconfig", Locale::En);
        assert!(config.iter().any(|line| line == "IPv6: 2001:db8:40::a/64"));
        assert!(!config.iter().any(|line| line.contains("DHCPv6")));
        assert!(one.command(&mut ws, host.node, outgoing, Locale::En)[0].starts_with("Reply from"));
    }

    #[test]
    fn one_worker_preserves_the_shared_pool_and_expiry() {
        let (mut ws, a, b) = lab();
        let before = ws.topology.clone();
        let ctx = egui::Context::default();
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        assert_eq!(
            ws.dhcpv6_leases
                .start(&ws.topology, ws.revision, b, &ctx, ws.ipv6_host.now()),
            Err(Problem::Busy)
        );
        finish(&mut ws);
        assert!(ws.dhcpv6_leases.active(a, ws.ipv6_host.now()));
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, b, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(matches!(ws.dhcpv6_leases.results[&b], Some(Ok(ref report))
            if report.exchange.result == AddressAssignment::NoAvailableAddress));
        ws.ipv6_host.advance();
        assert!(!ws.dhcpv6_leases.active(a, ws.ipv6_host.now()));
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, b, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(ws.dhcpv6_leases.active(b, ws.ipv6_host.now()));
        assert_eq!(ws.topology, before);
    }

    #[test]
    fn renewal_keeps_the_current_address_until_a_reply_and_extends_its_life() {
        let (mut ws, a, _) = lab();
        let ctx = egui::Context::default();
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        let old = ws.dhcpv6_leases.lease(a, ws.ipv6_host.now()).unwrap();
        ws.ipv6_host.observe_time(Tick(old.verified_at().0 + 1_000));
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        assert_eq!(ws.dhcpv6_leases.lease(a, ws.ipv6_host.now()), Some(old));
        finish(&mut ws);
        let renewed = ws.dhcpv6_leases.lease(a, ws.ipv6_host.now()).unwrap();
        assert!(renewed.valid_until() > old.valid_until());
        assert_eq!(renewed.verified_at(), old.verified_at());
        let tick = old.valid_until();
        assert_eq!(old.address_at(tick), None);
        assert!(renewed.address_at(tick).is_some());
        assert!(ws.dhcpv6_leases.renewals[&a].accepted);

        // Model a server losing its runtime lease book without changing its
        // address. Refusal must not erase the still-valid client observation.
        ws.dhcpv6_leases.session = None;
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(!ws.dhcpv6_leases.renewals[&a].accepted);
        assert_eq!(ws.dhcpv6_leases.lease(a, ws.ipv6_host.now()), Some(renewed));
        ws.ipv6_host.observe_time(renewed.valid_until());
        assert_eq!(ws.dhcpv6_leases.lease(a, ws.ipv6_host.now()), None);
    }

    #[test]
    fn in_flight_result_never_rewinds_the_shared_ipv6_clock() {
        let (mut ws, a, b) = lab();
        let ctx = egui::Context::default();
        ws.ipv6_host.advance();
        let start = ws.ipv6_host.now();
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, start)
            .unwrap();
        ws.ipv6_host.advance();
        ws.ipv6_host.advance();
        let advanced = ws.ipv6_host.now();
        finish(&mut ws);
        let Some(Ok(report)) = &ws.dhcpv6_leases.results[&a] else {
            panic!("no lease")
        };
        assert!(report.completed > start);
        assert!(report.completed < advanced);
        assert_eq!(ws.ipv6_host.now(), advanced);
        assert!(!ws.dhcpv6_leases.active(a, advanced));
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, b, &ctx, advanced)
            .unwrap();
        finish(&mut ws);
        assert!(ws.ipv6_host.now() > advanced);
        assert!(ws.dhcpv6_leases.active(b, ws.ipv6_host.now()));
    }

    #[test]
    fn topology_revision_drops_inflight_and_clears_observations() {
        let (mut ws, a, _) = lab();
        let ctx = egui::Context::default();
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        ws.record_history(ws.topology.clone());
        finish(&mut ws);
        assert!(ws.dhcpv6_leases.results.is_empty());
        assert!(ws.dhcpv6_leases.session.is_none());
        ws.dhcpv6_leases
            .start(&ws.topology, ws.revision, a, &ctx, ws.ipv6_host.now())
            .unwrap();
        finish(&mut ws);
        assert!(ws.dhcpv6_leases.active(a, ws.ipv6_host.now()));
        ws.record_history(ws.topology.clone());
        assert!(!ws.dhcpv6_leases.active(a, ws.ipv6_host.now()));
        assert!(ws.dhcpv6_leases.session.is_none());
    }
}
