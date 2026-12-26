//! Named IPv4 access policies for the simulated router console.
use super::{
    Error, ErrorKind, Mode, Op, Reply, SecurityView, Session, Token, interfaces, parse_ipv4,
};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, NodeId, Project,
    acl::{Address, Config, Direction, Kind, List, Port, Protocol, Rule, Verdict},
};
use std::fmt::Write as _;
use std::num::NonZeroU16;

impl Op {
    pub(super) fn is_acl(self) -> bool {
        matches!(
            self,
            Self::AclStandard
                | Self::AclExtended
                | Self::AclDelete
                | Self::AclNumbered
                | Self::AclDeleteNumbered
                | Self::AclPermit
                | Self::AclDeny
                | Self::AclRemoveRule
                | Self::AclApply
                | Self::AclUnapply
                | Self::AclShow
        )
    }
}

fn next<'a>(args: &mut &[Token<'a>], column: usize) -> Result<Token<'a>, Error> {
    let (&token, rest) = args
        .split_first()
        .ok_or(Error::new(ErrorKind::IncompleteCommand, column))?;
    *args = rest;
    Ok(token)
}

fn address(args: &mut &[Token<'_>], end: usize) -> Result<Address, Error> {
    let first = next(args, end)?;
    if first.text.eq_ignore_ascii_case("any") {
        Ok(Address::ANY)
    } else if first.text.eq_ignore_ascii_case("host") {
        Ok(Address::host(parse_ipv4(next(args, end)?)?))
    } else {
        Ok(Address {
            address: parse_ipv4(first)?,
            wildcard: parse_ipv4(next(args, end)?)?,
        })
    }
}

fn port(args: &mut &[Token<'_>], end: usize) -> Result<Port, Error> {
    if !args
        .first()
        .is_some_and(|arg| arg.text.eq_ignore_ascii_case("eq"))
    {
        return Ok(Port::Any);
    }
    let (_, values) = args.split_at(1);
    *args = values;
    let token = next(args, end)?;
    token
        .text
        .parse::<NonZeroU16>()
        .map(Port::Eq)
        .map_err(|_| Error::new(ErrorKind::InvalidAcl, token.column))
}

fn rule(kind: Kind, verdict: Verdict, mut args: &[Token<'_>]) -> Result<Rule, Error> {
    let end = args
        .last()
        .map_or(1, |token| token.column + token.text.len());
    let protocol = if kind == Kind::Standard {
        Protocol::Ip
    } else {
        let start = next(&mut args, end)?;
        match start.text.to_ascii_lowercase().as_str() {
            "ip" => Protocol::Ip,
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            "icmp" => Protocol::Icmp,
            _ => return Err(Error::new(ErrorKind::InvalidAcl, start.column)),
        }
    };
    let source = address(&mut args, end)?;
    let transport_ports = matches!(protocol, Protocol::Tcp | Protocol::Udp);
    let source_port = if transport_ports {
        port(&mut args, end)?
    } else {
        Port::Any
    };
    let destination = if kind == Kind::Extended {
        address(&mut args, end)?
    } else {
        Address::ANY
    };
    let destination_port = if transport_ports {
        port(&mut args, end)?
    } else {
        Port::Any
    };
    if let Some(extra) = args.first() {
        return Err(Error::new(ErrorKind::UnexpectedArgument, extra.column));
    }
    Ok(Rule {
        verdict,
        protocol,
        source,
        destination,
        source_port,
        destination_port,
    })
}

pub(super) fn number_kind(name: &str) -> Option<Kind> {
    let n: u16 = name.parse().ok()?;
    if n.to_string() != name {
        return None;
    }
    match n {
        1..=99 | 1300..=1999 => Some(Kind::Standard),
        100..=199 | 2000..=2699 => Some(Kind::Extended),
        _ => None,
    }
}

fn kind_text(kind: Kind) -> &'static str {
    match kind {
        Kind::Standard => "standard",
        Kind::Extended => "extended",
    }
}

fn address_text(address: Address) -> String {
    if address == Address::ANY {
        "any".into()
    } else if address.wildcard.is_unspecified() {
        format!("host {}", address.address)
    } else {
        format!("{} {}", address.address, address.wildcard)
    }
}

fn write_rule(out: &mut String, kind: Kind, rule: Rule) {
    out.push_str(match rule.verdict {
        Verdict::Permit => "permit ",
        Verdict::Deny => "deny ",
    });
    if kind == Kind::Extended {
        out.push_str(match rule.protocol {
            Protocol::Ip => "ip ",
            Protocol::Icmp => "icmp ",
            Protocol::Tcp => "tcp ",
            Protocol::Udp => "udp ",
        });
    }
    out.push_str(&address_text(rule.source));
    if let Port::Eq(value) = rule.source_port {
        let _ = write!(out, " eq {value}");
    }
    if kind == Kind::Extended {
        let _ = write!(out, " {}", address_text(rule.destination));
        if let Port::Eq(value) = rule.destination_port {
            let _ = write!(out, " eq {value}");
        }
    }
    out.push('\n');
}

pub(super) fn write_lists(out: &mut String, config: &Config) {
    for (name, list) in config.lists() {
        let _ = writeln!(out, "ip access-list {} {name}", kind_text(list.kind()));
        for rule in list.rules() {
            out.push(' ');
            write_rule(out, list.kind(), *rule);
        }
        out.push_str(" exit\n");
    }
}

pub(super) fn write_bindings(out: &mut String, config: &Config, port: u16) {
    for (direction, label) in [(Direction::In, "in"), (Direction::Out, "out")] {
        if let Some((name, _)) = config.binding(port, direction) {
            let _ = writeln!(out, " ip access-group {name} {label}");
        }
    }
}

impl Session {
    pub(super) fn execute_acl(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
        security: Option<SecurityView<'_>>,
    ) -> Result<Reply, Error> {
        let ports = project
            .node(device)
            .ok_or_else(|| Error::new(ErrorKind::DeviceNotSupported, column))?
            .ports();
        let invalid = || Error::new(ErrorKind::InvalidAcl, column);
        let mut reply = Reply::default();
        let mut config = project.acl(device, false).cloned().unwrap_or_default();
        let mut enter = None;
        match op {
            Op::AclShow => {
                if let Some(arg) = args.first()
                    && config.list(arg.text).is_none()
                {
                    return Err(Error::new(ErrorKind::InvalidAcl, arg.column));
                }
                for (name, list) in config.lists() {
                    if args.first().is_some_and(|arg| arg.text != name) {
                        continue;
                    }
                    let _ = writeln!(
                        reply.output,
                        "{} IP access list {name}",
                        kind_text(list.kind())
                    );
                    for (i, rule) in list.rules().iter().enumerate() {
                        let _ = write!(reply.output, " {} ", i + 1);
                        write_rule(&mut reply.output, list.kind(), *rule);
                    }
                    reply.output.push_str(" implicit deny\n");
                    if let Some(view) = security {
                        let mut observed = false;
                        for (&(at, direction, rule), hits) in view.acl_hits {
                            if at.node != device
                                || config.binding(at.port, direction).map(|(n, _)| n) != Some(name)
                            {
                                continue;
                            }
                            if rule.is_some_and(|number| number == 0 || number > list.rules().len())
                            {
                                continue;
                            }
                            let Some((_, descriptor)) =
                                interfaces(ports).find(|(port, ..)| at.port == *port)
                            else {
                                continue;
                            };
                            let rule = rule
                                .map_or_else(|| "implicit deny".into(), |n| format!("rule {n}"));
                            let direction = if direction == Direction::In {
                                "in"
                            } else {
                                "out"
                            };
                            let _ = writeln!(
                                reply.output,
                                " {} {direction}, {rule}: permit {}, deny {}, inspected return {}",
                                descriptor.name,
                                hits.permitted,
                                hits.denied,
                                hits.inspection_returns
                            );
                            observed = true;
                        }
                        if !observed {
                            reply.output.push_str(" No matches in this probe.\n");
                        }
                    } else {
                        reply.output.push_str(
                            " Counters unavailable without a current simulation probe.\n",
                        );
                    }
                }
                return Ok(reply);
            }
            Op::AclNumbered | Op::AclDeleteNumbered => {
                let number = args[0];
                let invalid_number = || Error::new(ErrorKind::InvalidAcl, number.column);
                let kind = number_kind(number.text).ok_or_else(invalid_number)?;
                let existing = config.list(number.text);
                if existing.is_some_and(|list| list.kind() != kind) {
                    return Err(invalid_number());
                }
                if op == Op::AclDeleteNumbered {
                    config
                        .delete_list(number.text)
                        .map_err(|_| invalid_number())?;
                } else {
                    let token = args[1];
                    let verdict = if token.text.eq_ignore_ascii_case("permit") {
                        Verdict::Permit
                    } else if token.text.eq_ignore_ascii_case("deny") {
                        Verdict::Deny
                    } else {
                        return Err(Error::new(ErrorKind::InvalidAcl, token.column));
                    };
                    let entry = rule(kind, verdict, &args[2..])?;
                    let mut list = existing.cloned().unwrap_or_else(|| List::new(kind));
                    list.append(entry).map_err(|_| invalid_number())?;
                    config
                        .set_list(number.text.into(), list)
                        .map_err(|_| invalid_number())?;
                }
            }
            Op::AclStandard | Op::AclExtended => {
                let name = args[0].text;
                let kind = if op == Op::AclStandard {
                    Kind::Standard
                } else {
                    Kind::Extended
                };
                if let Some(existing) = config.list(name) {
                    if existing.kind() != kind {
                        return Err(invalid());
                    }
                } else {
                    config
                        .set_list(name.into(), List::new(kind))
                        .map_err(|_| invalid())?;
                }
                enter = Some(name.to_owned());
            }
            Op::AclDelete => {
                let kind = match args[0].text.to_ascii_lowercase().as_str() {
                    "standard" => Kind::Standard,
                    "extended" => Kind::Extended,
                    _ => return Err(Error::new(ErrorKind::InvalidAcl, args[0].column)),
                };
                let name = args[1].text;
                if config.list(name).is_some_and(|list| list.kind() != kind) {
                    return Err(invalid());
                }
                config.delete_list(name).map_err(|_| invalid())?;
            }
            Op::AclPermit | Op::AclDeny | Op::AclRemoveRule => {
                let (owner, name) = self.acl.as_ref().ok_or_else(invalid)?;
                if *owner != device {
                    return Err(invalid());
                }
                let mut list = config.list(name).cloned().ok_or_else(invalid)?;
                if op == Op::AclRemoveRule {
                    let number = args[0]
                        .text
                        .parse::<usize>()
                        .map_err(|_| Error::new(ErrorKind::InvalidAcl, args[0].column))?;
                    list.remove(number).map_err(|_| invalid())?;
                } else {
                    let verdict = if op == Op::AclPermit {
                        Verdict::Permit
                    } else {
                        Verdict::Deny
                    };
                    list.append(rule(list.kind(), verdict, args)?)
                        .map_err(|_| invalid())?;
                }
                config.set_list(name.clone(), list).map_err(|_| invalid())?;
            }
            Op::AclApply | Op::AclUnapply => {
                let Mode::Interface(port) = self.mode else {
                    return Err(invalid());
                };
                if !project.permits_interface_ipv4(Endpoint { node: device, port }) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, column));
                }
                let name = args[0].text;
                let direction = match args[1].text.to_ascii_lowercase().as_str() {
                    "in" => Direction::In,
                    "out" => Direction::Out,
                    _ => return Err(Error::new(ErrorKind::InvalidAcl, args[1].column)),
                };
                let apply = op == Op::AclApply;
                if !apply
                    && config
                        .binding(port, direction)
                        .is_none_or(|(active, _)| active != name)
                {
                    return Err(invalid());
                }
                config
                    .assign(port, direction, apply.then_some(name))
                    .map_err(|_| invalid())?;
            }
            _ => return Err(invalid()),
        }
        project
            .cli_set_running_acl(device, config)
            .map_err(|_| invalid())?;
        if let Some(name) = enter {
            self.acl = Some((device, name));
            self.mode = Mode::Acl;
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::Profile;

    #[test]
    fn classic_numbered_lists_use_the_same_model_and_canonical_snapshot() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "access-list 99 deny host 192.0.2.10",
            "access-list 99 permit any",
            "access-list 100 permit tcp host 192.0.2.10 eq 12345 host 192.168.1.1 eq 80",
            "access-list 2699 deny ip any any",
            "interface G0/0",
            "ip access-group 99 in",
            "exit",
        ] {
            cli.execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let live = project.clone();
        for invalid in [
            "access-list 020 permit any",
            "access-list 200 permit any",
            "access-list 1300 deny tcp any any",
            "access-list 2700 deny ip any any",
            "no access-list 99",
        ] {
            assert!(
                cli.execute(&mut project, device, invalid).is_err(),
                "{invalid}"
            );
            assert_eq!(project, live);
        }
        let cfg = project.acl(device, false).unwrap();
        assert_eq!(cfg.list("99").unwrap().kind(), Kind::Standard);
        assert_eq!(cfg.list("100").unwrap().kind(), Kind::Extended);
        let canonical = export_config(&project, device, false).unwrap();
        assert!(canonical.contains("ip access-list standard 99"));
        assert!(canonical.contains("ip access-list extended 2699"));
        let mut copy = Project::default();
        assert_eq!(add(&mut copy, Profile::Router), device);
        preflight_config(&copy, device, &canonical)
            .unwrap()
            .apply(&mut copy)
            .unwrap();
        assert_eq!(copy, project);
        preflight_config(&project, device, "access-list 1300 permit any").unwrap();
        cli.execute(&mut project, device, "no access-list 2699")
            .unwrap();
        assert!(project.acl(device, false).unwrap().list("2699").is_none());
    }

    #[test]
    fn cli_sets_acl_atomically_and_exports_a_reproducible_running_config() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "ip access-list standard ADMINS",
            "permit host 192.0.2.10",
            "exit",
            "ip access-list extended OUTSIDE_IN",
            "deny ip any 192.168.1.0 0.0.0.255",
            "permit tcp host 192.0.2.10 eq 12345 host 192.168.1.1 eq 80",
            "permit ip any any",
            "exit",
            "interface G0/1",
            "ip access-group OUTSIDE_IN in",
            "end",
        ] {
            cli.execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let shown = cli
            .execute(&mut project, device, "show access-lists OUTSIDE_IN")
            .unwrap()
            .output;
        assert!(shown.contains("2 permit tcp"));
        assert!(shown.contains("implicit deny"));
        assert!(
            cli.suggestions(&project, device, "show access-lists OUT")
                .contains(&"OUTSIDE_IN".into())
        );
        let canonical = export_config(&project, device, false).unwrap();
        assert!(
            canonical
                .find("ip access-list extended OUTSIDE_IN")
                .unwrap()
                < canonical.find("ip access-group OUTSIDE_IN in").unwrap()
        );
        let mut restored = project.clone();
        restored.set_running_acl(device, Config::default()).unwrap();
        preflight_config(&restored, device, &canonical)
            .unwrap()
            .apply(&mut restored)
            .unwrap();
        assert_eq!(restored, project);
        assert!(restored.acl(device, true).is_none());
        for line in ["configure terminal", "ip access-list extended OUTSIDE_IN"] {
            cli.execute(&mut project, device, line).unwrap();
        }
        let before = project.clone();
        for line in [
            "permit tcp any host 192.0.2.1 eq 0",
            "permit udp any any extra",
            "no 100",
        ] {
            assert!(cli.execute(&mut project, device, line).is_err());
            assert_eq!(project, before);
        }
        cli.execute(&mut project, device, "no 2").unwrap();
        assert_eq!(
            project
                .acl(device, false)
                .unwrap()
                .list("OUTSIDE_IN")
                .unwrap()
                .rules()
                .len(),
            2
        );
    }

    #[test]
    fn switch_can_define_management_acl_but_cannot_bind_routed_port() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        assert!(!cli.suggestions(&project, device, "show access-").is_empty());
        for line in ["enable", "configure terminal"] {
            cli.execute(&mut project, device, line).unwrap();
        }
        cli.execute(&mut project, device, "ip access-list standard ADMINS")
            .unwrap();
        cli.execute(&mut project, device, "permit any").unwrap();
        cli.execute(&mut project, device, "exit").unwrap();
        assert!(project.acl(device, false).unwrap().list("ADMINS").is_some());
        cli.mode = Mode::Interface(0);
        let before = project.clone();
        assert!(
            cli.execute(&mut project, device, "ip access-group ADMINS in")
                .is_err()
        );
        assert_eq!(project, before);
    }
}
