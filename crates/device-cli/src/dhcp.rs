//! Router-only virtual configuration. A pool is staged until exit or end.
use super::{
    Error, ErrorKind, Mode, Op, Reply, Session, Token, dotted_mask, parse_ipv4, parse_mask,
    port_security,
};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    DhcpPool, DhcpReservation, HostIpv4, NodeId, Project, RouterDhcp, RouterSubnet,
};
use std::{fmt::Write as _, net::Ipv4Addr};

#[derive(Clone, Debug)]
pub(super) struct Draft {
    device: NodeId,
    name: String,
    original: Option<RouterSubnet>,
    original_reservations: Vec<DhcpReservation>,
    reservations: Vec<DhcpReservation>,
    network: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    dns: Option<Ipv4Addr>,
    tftp: Option<Ipv4Addr>,
}

fn pool_name(arg: Token<'_>) -> Result<&str, Error> {
    RouterDhcp::valid_name(arg.text)
        .then_some(arg.text)
        .ok_or(Error::new(ErrorKind::InvalidPoolName, arg.column))
}

pub(super) fn write_config(output: &mut String, model: &RouterDhcp) {
    for range in model.exclusions() {
        let start = range.start();
        let end = range.end();
        if start == end {
            let _ = writeln!(output, "ip dhcp excluded-address {start}");
        } else {
            let _ = writeln!(output, "ip dhcp excluded-address {start} {end}");
        }
    }
    for (name, spec) in model.pools() {
        let _ = writeln!(
            output,
            "ip dhcp pool {name}\n network {} {}",
            spec.network,
            dotted_mask(spec.prefix)
        );
        if let Some(gateway) = spec.gateway {
            let _ = writeln!(output, " default-router {gateway}");
        }
        if let Some(dns) = spec.dns {
            let _ = writeln!(output, " dns-server {dns}");
        }
        if let Some(address) = spec.tftp_server {
            let _ = writeln!(output, " option 150 ip {address}");
        }
        write_reservations(output, model, name);
        let _ = writeln!(output, " exit");
    }
}

fn write_reservations(output: &mut String, model: &RouterDhcp, name: &str) {
    for binding in model.reservations(name).unwrap_or_default() {
        let mac = port_security::format_address(binding.client_mac);
        let _ = writeln!(output, " reservation {mac} {}", binding.address);
    }
}

impl Session {
    pub(super) fn execute_dhcp(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        reply: &mut Reply,
    ) -> Result<(), Error> {
        // Show is read-only and reports declarations, not leases or reachability.
        if op == Op::ShowDhcpPools {
            if let Some(model) = project.router_dhcp(device, false) {
                for (name, spec) in model.pools() {
                    let gateway = spec.gateway.map_or("-".into(), |ip| ip.to_string());
                    let dns = spec.dns.map_or("-".into(), |ip| ip.to_string());
                    let _ = writeln!(
                        reply.output,
                        "{name} {}/{} default-router {gateway} dns-server {dns}",
                        spec.network, spec.prefix
                    );
                    write_reservations(&mut reply.output, model, name);
                }
            }
            return Ok(());
        }
        let arg = args[0];
        let error = |kind| Error::new(kind, arg.column);
        match op {
            Op::DhcpEnter => {
                let name = pool_name(arg)?.to_ascii_lowercase();
                let model = project.router_dhcp(device, false);
                let original = model.and_then(|model| model.subnet(&name));
                let reservations = model
                    .and_then(|model| model.reservations(&name))
                    .unwrap_or_default()
                    .to_vec();
                self.dhcp = Some(Draft {
                    original_reservations: reservations.clone(),
                    reservations,
                    device,
                    name,
                    original,
                    network: original.map(|old| (old.network, old.prefix)),
                    gateway: original.and_then(|old| old.gateway),
                    dns: original.and_then(|old| old.dns),
                    tftp: original.and_then(|old| old.tftp_server),
                });
                self.mode = Mode::Dhcp;
            }
            Op::DhcpNetwork | Op::DhcpRouter | Op::DhcpDns | Op::DhcpTftp => {
                let draft = self
                    .dhcp
                    .as_mut()
                    .filter(|draft| draft.device == device)
                    .ok_or_else(|| error(ErrorKind::StaleDhcpDraft))?;
                let ip = parse_ipv4(arg)?;
                if op == Op::DhcpNetwork {
                    let prefix = parse_mask(args[1])?;
                    DhcpPool::for_subnet(ip, prefix, None, None, &[])
                        .map_err(|_| error(ErrorKind::InvalidDhcpPool))?;
                    draft.network = Some((ip, prefix));
                } else {
                    if !HostIpv4::valid_address(ip) {
                        return Err(error(ErrorKind::InvalidIpv4));
                    }
                    match op {
                        Op::DhcpRouter => draft.gateway = Some(ip),
                        Op::DhcpDns => draft.dns = Some(ip),
                        Op::DhcpTftp => draft.tftp = Some(ip),
                        _ => unreachable!(),
                    }
                }
            }
            Op::DhcpReservation | Op::DhcpUnreserve => {
                let draft = self
                    .dhcp
                    .as_mut()
                    .filter(|draft| draft.device == device)
                    .ok_or_else(|| error(ErrorKind::StaleDhcpDraft))?;
                let client_mac = port_security::address(arg.text)
                    .ok_or_else(|| error(ErrorKind::InvalidDhcpReservation))?;
                let entries = &mut draft.reservations;
                let found = entries.binary_search_by_key(&client_mac, |entry| entry.client_mac);
                if op == Op::DhcpUnreserve {
                    if let Ok(index) = found {
                        entries.remove(index);
                    }
                } else {
                    let address = parse_ipv4(args[1])?;
                    let invalid = || Error::new(ErrorKind::InvalidDhcpReservation, args[1].column);
                    if !HostIpv4::valid_address(address)
                        || entries
                            .iter()
                            .any(|entry| entry.address == address && entry.client_mac != client_mac)
                    {
                        return Err(invalid());
                    }
                    let binding = DhcpReservation {
                        client_mac,
                        address,
                    };
                    match found {
                        Ok(index) => entries[index] = binding,
                        Err(index) if entries.len() < DhcpPool::MAX_RESERVATIONS => {
                            entries.insert(index, binding)
                        }
                        Err(_) => return Err(invalid()),
                    }
                }
            }
            Op::DhcpRemove | Op::DhcpExclude | Op::DhcpUnexclude => {
                let mut model = project
                    .router_dhcp(device, false)
                    .cloned()
                    .unwrap_or_default();
                if op == Op::DhcpRemove {
                    model.remove_pool(pool_name(arg)?);
                } else {
                    let from = parse_ipv4(arg)?;
                    let to = args
                        .get(1)
                        .copied()
                        .map(parse_ipv4)
                        .transpose()?
                        .unwrap_or(from);
                    if !HostIpv4::valid_address(from) || !HostIpv4::valid_address(to) || from > to {
                        return Err(error(ErrorKind::InvalidDhcpExclusion));
                    }
                    if op == Op::DhcpExclude {
                        model
                            .exclude(from, to)
                            .map_err(|_| error(ErrorKind::InvalidDhcpExclusion))?;
                    } else {
                        model.unexclude(from, to);
                    }
                }
                project
                    .cli_set_running_router_dhcp(device, model)
                    .map_err(|_| error(ErrorKind::ConfigurationRejected))?;
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    pub(super) fn commit_dhcp(
        &mut self,
        project: &mut Project,
        device: NodeId,
        column: usize,
    ) -> Result<(), Error> {
        let error = |kind| Error::new(kind, column);
        let draft = self
            .dhcp
            .as_ref()
            .filter(|draft| draft.device == device)
            .ok_or_else(|| error(ErrorKind::StaleDhcpDraft))?;
        let (network, prefix) = draft
            .network
            .ok_or_else(|| error(ErrorKind::MissingDhcpNetwork))?;
        let mut model = project
            .router_dhcp(device, false)
            .cloned()
            .unwrap_or_default();
        if model.subnet(&draft.name) != draft.original
            || model.reservations(&draft.name).unwrap_or_default() != draft.original_reservations
        {
            return Err(error(ErrorKind::StaleDhcpDraft));
        }
        // Revalidate the full draft together in an isolated copy. A user can
        // change the subnet and replace its old bindings in the same commit.
        if draft.original.is_some() {
            model
                .set_reservations(&draft.name, &[])
                .map_err(|_| error(ErrorKind::InvalidDhcpReservation))?;
        }
        model
            .set_pool(
                &draft.name,
                RouterSubnet {
                    network,
                    prefix,
                    gateway: draft.gateway,
                    dns: draft.dns,
                    tftp_server: draft.tftp,
                },
            )
            .map_err(|_| error(ErrorKind::InvalidDhcpPool))?;
        model
            .set_reservations(&draft.name, &draft.reservations)
            .map_err(|_| error(ErrorKind::InvalidDhcpReservation))?;
        project
            .cli_set_running_router_dhcp(device, model)
            .map_err(|_| error(ErrorKind::ConfigurationRejected))?;
        self.dhcp = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfigError, export_config, preflight_config, tests::add};
    use netlab_topology::{Endpoint, Profile};

    #[test]
    fn router_only_draft_validates_atomically_and_can_be_discarded() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        for input in ["enable", "configure terminal"] {
            cli.execute(&mut project, switch, input).unwrap();
        }
        assert!(cli.suggestions(&project, switch, "ip dhcp ").is_empty());
        assert_eq!(
            cli.execute(&mut project, switch, "ip dhcp pool student")
                .unwrap_err()
                .kind,
            ErrorKind::UnknownCommand
        );
        assert!(
            cli.suggestions(&project, router, "ip dhcp ")
                .contains(&"pool".into())
        );

        let initial = project.clone();
        let mut call = |input: &str| cli.execute(&mut project, router, input);
        assert_eq!(call("default router 10.10.0.1").unwrap_err().column, 1);
        assert_eq!(
            call("ip dhcp excluded-address 10.10.0.9 10.10.0.1")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidDhcpExclusion
        );
        assert_eq!(
            call("ip dhcp excluded-address 10.10.0.9 10.10.0.1 garbage")
                .unwrap_err()
                .kind,
            ErrorKind::UnexpectedArgument
        );
        assert_eq!(
            call("ip dhcp pool invalid.name").unwrap_err().kind,
            ErrorKind::InvalidPoolName
        );
        call("ip dhcp pool Student").unwrap();
        assert_eq!(
            call("exit").unwrap_err().kind,
            ErrorKind::MissingDhcpNetwork
        );
        assert_eq!(
            call("ip dhcp excluded-address 10.10.0.1").unwrap_err().kind,
            ErrorKind::UnknownCommand
        );
        assert_eq!(
            call("network 10.10.0.5 255.255.255.0").unwrap_err().kind,
            ErrorKind::InvalidDhcpPool
        );
        assert_eq!(
            call("network 10.10.0.0 255.0.255.0").unwrap_err().column,
            19
        );
        call("network 10.10.0.0 255.255.255.0").unwrap();
        call("default-router 10.11.0.1").unwrap();
        assert_eq!(call("end").unwrap_err().kind, ErrorKind::InvalidDhcpPool);
        call("abort").unwrap();
        assert_eq!(cli.mode(), Mode::Global);
        assert_eq!(project, initial);
    }

    #[test]
    fn router_running_startup_preflight_and_legacy_are_isolated() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let other = add(&mut project, Profile::Router);
        let mut session = Session::default();
        let template = "ip dhcp excluded-address 10.10.0.1 10.10.0.9\n\
                        ip dhcp pool student\n network 10.10.0.0 255.255.255.0\n \
                        default-router 10.10.0.1\n dns-server 10.10.0.2\n exit";
        let initial = project.clone();
        let preview = preflight_config(&project, device, template).unwrap();
        assert_eq!(project, initial);
        assert!(preview.after().contains("ip dhcp pool student"));
        assert!(matches!(
            preflight_config(
                &project,
                device,
                "ip dhcp pool incomplete\nnetwork 10.10.0.0 255.255.255.0"
            ),
            Err(ConfigError::Line {
                number: 3,
                error: Error {
                    kind: ErrorKind::IncompleteCommand,
                    ..
                }
            })
        ));
        preview.apply(&mut project).unwrap();
        let declared = export_config(&project, device, false).unwrap();
        assert!(
            !export_config(&project, device, true)
                .unwrap()
                .contains("student")
        );
        let stale = preflight_config(&project, device, &declared).unwrap();
        let run = |project: &mut Project, session: &mut Session, input: &str| {
            session.execute(project, device, input)
        };
        for input in [
            "enable",
            "write memory",
            "conf t",
            "ip dhcp pool conflict",
            "network 10.10.0.128 255.255.255.128",
        ] {
            run(&mut project, &mut session, input).unwrap();
        }
        assert_eq!(
            run(&mut project, &mut session, "exit").unwrap_err().kind,
            ErrorKind::InvalidDhcpPool
        );
        for input in [
            "abort",
            "no ip dhcp pool STUDENT",
            "no ip dhcp excluded-address 10.10.0.1 10.10.0.9",
            "end",
        ] {
            run(&mut project, &mut session, input).unwrap();
        }
        assert!(project.router_dhcp(device, false).is_none());
        assert_eq!(stale.apply(&mut project), Err(ConfigError::StalePreview));
        assert_eq!(export_config(&project, device, true).unwrap(), declared);
        run(&mut project, &mut session, "reload").unwrap();
        run(&mut project, &mut session, "enable").unwrap();
        assert_eq!(
            run(&mut project, &mut session, "show ip dhcp pool")
                .unwrap()
                .output,
            "student 10.10.0.0/24 default-router 10.10.0.1 dns-server 10.10.0.2\n"
        );
        assert_eq!(
            run(&mut project, &mut session, "show running-config")
                .unwrap()
                .output,
            declared
        );

        let endpoint = Endpoint {
            node: other,
            port: 0,
        };
        let pool = DhcpPool::new("10.10.0.10".parse().unwrap(), 24, 10, None, None, &[]).unwrap();
        project
            .set_running_dhcp_pool(endpoint, Some(pool.clone()))
            .unwrap();
        let before = project.clone();
        assert!(preflight_config(&project, other, template).is_err());
        assert_eq!(project, before);
        preflight_config(&project, other, "hostname Other")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.dhcp_pool(endpoint, false), Some(&pool));
    }

    #[test]
    fn router_reservation_round_trips_config_and_changes_atomically() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let target = add(&mut project, Profile::Router);
        let mut session = Session::default();
        let run = |project: &mut Project, session: &mut Session, input: &str| {
            session.execute(project, router, input)
        };
        let empty = project.clone();
        for input in [
            "enable",
            "conf t",
            "ip dhcp pool clients",
            "network 192.0.2.0 255.255.255.0",
            "default-router 192.0.2.1",
            "reservation 0200.0000.000A 192.0.2.20",
        ] {
            run(&mut project, &mut session, input).unwrap();
        }
        assert_eq!(project, empty);
        for input in [
            "reservation 0000.0000.0000 192.0.2.21",
            "reservation 0300.0000.0001 192.0.2.21",
            "reservation 02:00:00:00:00:01 192.0.2.21",
            "reservation 0200.0000.000B 192.0.2.20",
        ] {
            assert_eq!(
                run(&mut project, &mut session, input).unwrap_err().kind,
                ErrorKind::InvalidDhcpReservation
            );
        }
        run(
            &mut project,
            &mut session,
            "reservation 0200.0000.000b 192.0.2.1",
        )
        .unwrap();
        assert_eq!(
            run(&mut project, &mut session, "end").unwrap_err().kind,
            ErrorKind::InvalidDhcpReservation
        );
        assert_eq!(project, empty);
        assert_eq!(session.mode(), Mode::Dhcp);
        run(&mut project, &mut session, "no reservation 0200.0000.000B").unwrap();
        run(&mut project, &mut session, "end").unwrap();
        let export = export_config(&project, router, false).unwrap();
        assert!(export.contains(" reservation 0200.0000.000a 192.0.2.20\n"));
        assert!(
            !export_config(&project, router, true)
                .unwrap()
                .contains("reservation ")
        );
        assert!(
            run(&mut project, &mut session, "show ip dhcp pool")
                .unwrap()
                .output
                .contains("reservation 0200.0000.000a 192.0.2.20")
        );
        let mirror = project.clone();
        preflight_config(&project, target, &export)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(
            project.router_dhcp(router, false),
            project.router_dhcp(target, false)
        );
        assert_eq!(
            project.router_dhcp(router, false),
            mirror.router_dhcp(router, false)
        );

        for input in [
            "write memory",
            "conf t",
            "ip dhcp pool clients",
            "network 198.51.100.0 255.255.255.0",
            "default-router 198.51.100.1",
        ] {
            run(&mut project, &mut session, input).unwrap();
        }
        let stable = project.clone();
        assert_eq!(
            run(&mut project, &mut session, "end").unwrap_err().kind,
            ErrorKind::InvalidDhcpReservation
        );
        assert_eq!(project, stable);
        run(
            &mut project,
            &mut session,
            "reservation 0200.0000.000a 198.51.100.20",
        )
        .unwrap();
        run(&mut project, &mut session, "end").unwrap();
        assert!(
            export_config(&project, router, false)
                .unwrap()
                .contains("reservation 0200.0000.000a 198.51.100.20")
        );
        assert_eq!(export_config(&project, router, true).unwrap(), export);
        run(&mut project, &mut session, "reload").unwrap();
        assert_eq!(export_config(&project, router, false).unwrap(), export);
    }

    #[test]
    fn concurrent_console_rejects_a_reservation_only_edit_as_stale() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut a = Session::default();
        let mut b = Session::default();
        for input in [
            "enable",
            "conf t",
            "ip dhcp pool lab",
            "network 192.0.2.0 255.255.255.0",
            "exit",
        ] {
            a.execute(&mut project, router, input).unwrap();
        }
        for input in [
            "enable",
            "conf t",
            "ip dhcp pool lab",
            "reservation 0200.0000.000a 192.0.2.20",
        ] {
            b.execute(&mut project, router, input).unwrap();
        }
        for input in [
            "ip dhcp pool lab",
            "reservation 0200.0000.000b 192.0.2.21",
            "exit",
        ] {
            a.execute(&mut project, router, input).unwrap();
        }
        let stable = project.clone();
        assert_eq!(
            b.execute(&mut project, router, "exit").unwrap_err().kind,
            ErrorKind::StaleDhcpDraft
        );
        assert_eq!(project, stable);
        b.execute(&mut project, router, "abort").unwrap();
        assert_eq!(b.mode(), Mode::Global);
    }

    #[test]
    fn concurrent_console_cannot_overwrite_changed_pool_draft() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut first = Session::default();
        let mut second = Session::default();
        for console in [&mut first, &mut second] {
            for line in [
                "enable",
                "conf t",
                "ip dhcp pool student",
                "network 10.10.0.0 255.255.255.0",
            ] {
                console.execute(&mut project, router, line).unwrap();
            }
        }
        first.execute(&mut project, router, "end").unwrap();
        let saved = project.clone();
        second
            .execute(&mut project, router, "default-router 10.10.0.1")
            .unwrap();
        assert_eq!(
            second
                .execute(&mut project, router, "end")
                .unwrap_err()
                .kind,
            ErrorKind::StaleDhcpDraft
        );
        assert_eq!(project, saved);
        second.execute(&mut project, router, "abort").unwrap();
    }
}
