//! A bounded subset of classroom IOS CME commands; no host telephony.
use super::{Error, ErrorKind, Mode, Reply, Session, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    NodeId, Project,
    voip::{Cme, Config, ControllerAddress, DialPeer, Extension, MAX_CME_ENTRIES},
};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operation {
    Enter,
    Remove,
    MaxPhones,
    MaxDn,
    Source,
    AutoAssign,
    Bootstrap,
    Dn,
    Number,
    RemoveDn,
    Peer,
    Pattern,
    Target,
    RemovePeer,
    Show,
}

pub(super) fn write_config(out: &mut String, c: &Cme) {
    let _ = writeln!(
        out,
        "telephony-service\n max-ephones {}\n max-dn {}",
        c.max_ephones, c.max_dn
    );
    if let Some(source) = c.source {
        let _ = writeln!(out, " ip source-address {} port {}", source.get(), c.port);
    }
    if let Some((start, end)) = c.auto_assign {
        let _ = writeln!(out, " auto assign {start} to {end}");
    }
    let _ = writeln!(out, " exit");
    for (id, number) in &c.numbers {
        let _ = writeln!(out, "ephone-dn {id}\n number {}\n exit", number.as_str());
    }
    for (id, peer) in &c.peers {
        let _ = writeln!(out, "dial-peer voice {id} voip");
        if let Some(pattern) = &peer.pattern {
            let _ = writeln!(out, " destination-pattern {pattern}");
        }
        if let Some(target) = peer.target {
            let _ = writeln!(out, " session target ipv4:{}", target.get());
        }
        let _ = writeln!(out, " exit");
    }
}

fn index(token: Token<'_>) -> Result<u16, Error> {
    token
        .text
        .parse::<u16>()
        .ok()
        .filter(|v| (1..=MAX_CME_ENTRIES).contains(v))
        .ok_or(Error::new(ErrorKind::UnexpectedArgument, token.column))
}
fn literal(token: Token<'_>, expected: &str) -> Result<(), Error> {
    if token.text.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnexpectedArgument, token.column))
    }
}

impl Session {
    pub(super) fn execute_cme(
        &mut self,
        project: &mut Project,
        node: NodeId,
        operation: Operation,
        arguments: &[Token<'_>],
        reply: &mut Reply,
        column: usize,
    ) -> Result<(), Error> {
        use Operation::*;
        let reject = || Error::new(ErrorKind::ConfigurationRejected, column);
        let config = project.voip(node, false);
        let mut cfg = match config {
            Some(Config::Cme { settings }) => settings.clone(),
            _ => Cme::default(),
        };
        if operation == Show {
            if matches!(config, Some(Config::Cme { .. })) {
                write_config(&mut reply.output, &cfg);
            } else {
                reply.output.push_str("CME is not configured.\n");
            }
            return Ok(());
        }
        if operation == Remove {
            project
                .cli_set_running_voip(node, None)
                .map_err(|_| reject())?;
            return Ok(());
        }
        let mut mode = self.mode;
        match operation {
            Enter => mode = Mode::Telephony,
            MaxPhones => cfg.max_ephones = index(arguments[0])?,
            MaxDn => cfg.max_dn = index(arguments[0])?,
            Source => {
                cfg.source = ControllerAddress::new(super::parse_ipv4(arguments[0])?);
                literal(arguments[1], "port")?;
                cfg.port = arguments[2]
                    .text
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or(Error::new(
                        ErrorKind::UnexpectedArgument,
                        arguments[2].column,
                    ))?;
                if cfg.source.is_none() {
                    return Err(reject());
                }
            }
            AutoAssign => {
                literal(arguments[1], "to")?;
                cfg.auto_assign = Some((index(arguments[0])?, index(arguments[2])?));
            }
            Bootstrap => {
                if cfg.source.is_none() || cfg.available_numbers().next().is_none() {
                    return Err(reject());
                }
                reply
                    .output
                    .push_str("Virtual CME bootstrap profiles ready.\n");
            }
            Dn => mode = Mode::EphoneDn(index(arguments[0])?),
            Number => {
                let Mode::EphoneDn(id) = mode else {
                    return Err(reject());
                };
                let number = Extension::new(arguments[0].text).ok_or_else(reject)?;
                cfg.numbers.insert(id, number);
            }
            RemoveDn => {
                cfg.numbers.remove(&index(arguments[0])?);
            }
            Peer => {
                literal(arguments[1], "voip")?;
                let id = index(arguments[0])?;
                cfg.peers.entry(id).or_default();
                mode = Mode::DialPeer(id);
            }
            Pattern => {
                let Mode::DialPeer(id) = mode else {
                    return Err(reject());
                };
                let pattern = arguments[0].text;
                if !DialPeer::valid_pattern(pattern) {
                    return Err(reject());
                }
                cfg.peers.entry(id).or_default().pattern = Some(pattern.to_owned());
            }
            Target => {
                let Mode::DialPeer(id) = mode else {
                    return Err(reject());
                };
                let target = arguments[0]
                    .text
                    .strip_prefix("ipv4:")
                    .and_then(|s| s.parse().ok())
                    .and_then(ControllerAddress::new)
                    .ok_or_else(reject)?;
                cfg.peers.entry(id).or_default().target = Some(target);
            }
            RemovePeer => {
                cfg.peers.remove(&index(arguments[0])?);
            }
            Show | Remove => unreachable!(),
        }
        project
            .cli_set_running_voip(node, Some(Config::Cme { settings: cfg }))
            .map_err(|_| reject())?;
        self.mode = mode;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::add;
    use netlab_topology::Profile;
    #[test]
    fn cme_cli_builds_typed_config_and_round_trips() {
        let mut p = Project::default();
        let r = add(&mut p, Profile::Router);
        let mut s = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "telephony-service",
            "max-ephones 5",
            "max-dn 5",
            "ip source-address 10.0.0.1 port 2000",
            "auto assign 1 to 1",
            "exit",
            "ephone-dn 1",
            "number 6000",
            "exit",
            "dial-peer voice 1 voip",
            "destination-pattern 7000",
            "session target ipv4:192.168.0.2",
            "end",
        ] {
            s.execute(&mut p, r, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let Some(Config::Cme { settings }) = p.voip(r, false) else {
            panic!()
        };
        assert_eq!(
            settings.available_numbers().next().unwrap().as_str(),
            "6000"
        );
        assert_eq!(
            settings
                .peer_for(&Extension::new("7000").unwrap())
                .unwrap()
                .get()
                .to_string(),
            "192.168.0.2"
        );
        let out = s.execute(&mut p, r, "show running-config").unwrap().output;
        assert!(out.contains("destination-pattern 7000"));
        assert!(out.contains("number 6000"));
        let old = p.clone();
        s.execute(&mut p, r, "configure terminal").unwrap();
        s.execute(&mut p, r, "telephony-service").unwrap();
        assert!(s.execute(&mut p, r, "max-ephones 99").is_err());
        assert_eq!(p, old);
    }
}
