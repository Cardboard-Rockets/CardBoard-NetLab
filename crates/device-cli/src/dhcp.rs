//! Router-only virtual configuration. A pool is staged until exit or end.
use super::{
    Error, ErrorKind, Mode, Op, Reply, Session, Token, dotted_mask, parse_ipv4, parse_mask,
};
use netlab_topology::{DhcpPool, HostIpv4, NodeId, Project, RouterDhcp, RouterSubnet};
use std::{fmt::Write as _, net::Ipv4Addr};

#[derive(Clone, Debug)]
pub(super) struct Draft {
    device: NodeId,
    name: String,
    original: Option<RouterSubnet>,
    network: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    dns: Option<Ipv4Addr>,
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
        let _ = writeln!(output, " exit");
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
                }
            }
            return Ok(());
        }
        let arg = args[0];
        let error = |kind| Error::new(kind, arg.column);
        match op {
            Op::DhcpEnter => {
                let name = pool_name(arg)?.to_ascii_lowercase();
                let original = project
                    .router_dhcp(device, false)
                    .and_then(|model| model.subnet(&name));
                self.dhcp = Some(Draft {
                    device,
                    name,
                    original,
                    network: original.map(|old| (old.network, old.prefix)),
                    gateway: original.and_then(|old| old.gateway),
                    dns: original.and_then(|old| old.dns),
                });
                self.mode = Mode::Dhcp;
            }
            Op::DhcpNetwork | Op::DhcpRouter | Op::DhcpDns => {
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
                        _ => unreachable!(),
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
                    .set_running_router_dhcp(device, model)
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
        if model.subnet(&draft.name) != draft.original {
            return Err(error(ErrorKind::StaleDhcpDraft));
        }
        model
            .set_pool(
                &draft.name,
                RouterSubnet {
                    network,
                    prefix,
                    gateway: draft.gateway,
                    dns: draft.dns,
                },
            )
            .map_err(|_| error(ErrorKind::InvalidDhcpPool))?;
        project
            .set_running_router_dhcp(device, model)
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
