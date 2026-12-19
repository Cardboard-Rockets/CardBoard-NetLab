//! Named IPv4 access policies for the simulated router console.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, Token, parse_ipv4};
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
    ) -> Result<Reply, Error> {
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
                }
                return Ok(reply);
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
            .set_running_acl(device, config)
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
    fn switch_cannot_enter_acl_configuration_or_list_commands() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        assert!(cli.suggestions(&project, device, "show access-").is_empty());
        for line in ["enable", "configure terminal"] {
            cli.execute(&mut project, device, line).unwrap();
        }
        let before = project.clone();
        assert!(
            cli.execute(&mut project, device, "ip access-list standard ADMINS")
                .is_err()
        );
        assert_eq!(project, before);
    }
}
