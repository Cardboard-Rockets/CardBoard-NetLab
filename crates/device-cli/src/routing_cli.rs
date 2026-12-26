//! Cisco-like process selectors over the existing per-interface routing model.
use super::{
    Error, ErrorKind, Mode, Op, Reply, Session, Token, interfaces, parse_ipv4, resolve_interface,
};
use crate::settings::SettingEditor as _;
use netlab_topology::{Endpoint, NodeId, Project, eigrp, hsrp, ospf};
use std::{
    fmt::Write as _,
    num::{NonZeroU16, NonZeroU32},
};

impl Op {
    pub(super) fn is_routing_config(self) -> bool {
        matches!(
            self,
            Self::OspfProcess
                | Self::EigrpProcess
                | Self::ProcessNetwork(_)
                | Self::ProcessPassive(_)
                | Self::StandbyIp(_)
                | Self::ShowStandby
        )
    }
}

impl Session {
    pub(super) fn execute_routing_config(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
    ) -> Result<Reply, Error> {
        let rejected = || {
            Error::new(
                ErrorKind::ConfigurationRejected,
                args.first().map_or(1, |arg| arg.column),
            )
        };
        let ports = project.node(device).ok_or_else(rejected)?.ports();
        let mut output = String::new();
        match op {
            Op::OspfProcess => {
                let process = args[0]
                    .text
                    .parse::<u32>()
                    .ok()
                    .filter(|v| *v > 0 && *v <= 65535)
                    .ok_or_else(rejected)?;
                self.mode = Mode::OspfProcess(process);
            }
            Op::EigrpProcess => {
                let asn = args[0].text.parse::<NonZeroU16>().map_err(|_| rejected())?;
                if interfaces(ports).any(|(port, _)| {
                    project
                        .eigrp_interface(Endpoint { node: device, port }, false)
                        .is_some_and(|cfg| cfg.asn != asn)
                }) {
                    return Err(rejected());
                }
                self.mode = Mode::EigrpProcess(asn);
            }
            Op::ProcessNetwork(enable) => {
                let network = parse_ipv4(args[0])?;
                let (wildcard, area) = match self.mode {
                    Mode::OspfProcess(_)
                        if args.len() == 4 && args[2].text.eq_ignore_ascii_case("area") =>
                    {
                        (
                            u32::from(parse_ipv4(args[1])?),
                            Some(
                                args[3]
                                    .text
                                    .parse::<u32>()
                                    .ok()
                                    .or_else(|| {
                                        args[3]
                                            .text
                                            .parse::<std::net::Ipv4Addr>()
                                            .ok()
                                            .map(u32::from)
                                    })
                                    .ok_or_else(rejected)?,
                            ),
                        )
                    }
                    Mode::EigrpProcess(_) if args.len() == 1 => {
                        let first = network.octets()[0];
                        (
                            if first < 128 {
                                0x00ff_ffff
                            } else if first < 192 {
                                0x0000_ffff
                            } else {
                                0xff
                            },
                            None,
                        )
                    }
                    Mode::EigrpProcess(_) if args.len() == 2 => {
                        (u32::from(parse_ipv4(args[1])?), None)
                    }
                    _ => return Err(rejected()),
                };
                let peers = interfaces(ports)
                    .filter_map(|(port, _)| {
                        let end = Endpoint { node: device, port };
                        let ip = project.interface_ipv4(end, false)?;
                        (((u32::from(ip.address()) ^ u32::from(network)) & !wildcard) == 0)
                            .then_some(end)
                    })
                    .collect::<Vec<_>>();
                if peers.is_empty() {
                    output.push_str("No configured interface matches this selector; configure interface IPv4 first. No changes made.\n");
                    return Ok(Reply { output });
                }
                let mut staged = project.clone();
                for at in peers {
                    if let Some(area) = area {
                        let existing = staged.ospf_interface(at, ospf::Version::V2, false);
                        let cfg = enable.then_some(ospf::Interface {
                            area,
                            cost: existing.map_or(NonZeroU16::new(1).unwrap(), |c| c.cost),
                            mode: existing.map_or(ospf::Mode::Active, |c| c.mode),
                        });
                        staged
                            .cli_set_running_ospf_interface(at, ospf::Version::V2, cfg)
                            .map_err(|_| rejected())?;
                    } else if let Mode::EigrpProcess(asn) = self.mode {
                        let old = staged.eigrp_interface(at, false);
                        let cfg = enable.then_some(eigrp::Interface {
                            asn,
                            mode: old.map_or(eigrp::Mode::Active, |c| c.mode),
                            bandwidth_kbps: old
                                .map_or(NonZeroU32::new(100_000).unwrap(), |c| c.bandwidth_kbps),
                            delay_tens_us: old
                                .map_or(NonZeroU32::new(100).unwrap(), |c| c.delay_tens_us),
                        });
                        staged
                            .cli_set_running_eigrp_interface(at, cfg)
                            .map_err(|_| rejected())?;
                    }
                }
                *project = staged;
                output.push_str("Applied selector to matching configured interfaces.\n");
            }
            Op::ProcessPassive(passive) => {
                let mut targets = Vec::new();
                if args[0].text.eq_ignore_ascii_case("default") {
                    targets.extend(interfaces(ports).map(|(id, _)| id));
                } else {
                    targets.push(resolve_interface(ports, args[0].text).ok_or_else(rejected)?);
                }
                let mut staged = project.clone();
                let mut count = 0;
                for port in targets {
                    let at = Endpoint { node: device, port };
                    match self.mode {
                        Mode::OspfProcess(_) => {
                            if let Some(mut config) =
                                staged.ospf_interface(at, ospf::Version::V2, false)
                            {
                                config.mode = if passive {
                                    ospf::Mode::Passive
                                } else {
                                    ospf::Mode::Active
                                };
                                staged
                                    .cli_set_running_ospf_interface(
                                        at,
                                        ospf::Version::V2,
                                        Some(config),
                                    )
                                    .map_err(|_| rejected())?;
                                count += 1;
                            }
                        }
                        Mode::EigrpProcess(asn) => {
                            if let Some(mut config) =
                                staged.eigrp_interface(at, false).filter(|c| c.asn == asn)
                            {
                                config.mode = if passive {
                                    eigrp::Mode::Passive
                                } else {
                                    eigrp::Mode::Active
                                };
                                staged
                                    .cli_set_running_eigrp_interface(at, Some(config))
                                    .map_err(|_| rejected())?;
                                count += 1;
                            }
                        }
                        _ => return Err(rejected()),
                    }
                }
                if count == 0 {
                    return Err(rejected());
                }
                *project = staged;
            }
            Op::StandbyIp(enable) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(rejected());
                };
                let at = Endpoint { node: device, port };
                let group = args[0].text.parse::<u8>().map_err(|_| rejected())?;
                let old = project.hsrp_interface(at, false);
                let cfg = match args.get(1).map(|a| a.text.to_ascii_lowercase()).as_deref() {
                    Some("ip") if enable && args.len() == 3 => {
                        let ip = parse_ipv4(args[2])?;
                        let old = old.filter(|cfg| cfg.group == group);
                        Some(
                            hsrp::Interface::new(
                                group,
                                ip,
                                old.map_or(100, |cfg| cfg.priority),
                                old.is_some_and(|cfg| cfg.preempt),
                            )
                            .ok_or_else(rejected)?,
                        )
                    }
                    Some("priority") if enable && args.len() == 3 => {
                        let mut cfg = old.filter(|cfg| cfg.group == group).ok_or_else(rejected)?;
                        cfg.priority = args[2].text.parse().map_err(|_| rejected())?;
                        Some(cfg)
                    }
                    Some("preempt") if args.len() == 2 => {
                        let mut cfg = old.filter(|cfg| cfg.group == group).ok_or_else(rejected)?;
                        cfg.preempt = enable;
                        Some(cfg)
                    }
                    None if !enable && old.is_some_and(|cfg| cfg.group == group) => None,
                    Some("ip") if !enable && old.is_some_and(|cfg| cfg.group == group) => None,
                    _ => return Err(rejected()),
                };
                project
                    .cli_set_running_hsrp_interface(at, cfg)
                    .map_err(|_| rejected())?;
            }
            Op::ShowStandby => {
                let mut runtime =
                    netlab_packet_core::hsrp::Session::new(project).map_err(|_| rejected())?;
                let mut now = runtime.now();
                now.0 += 30 * 10_000;
                runtime.advance(now).map_err(|_| rejected())?;
                output.push_str("HSRP groups (virtual election snapshot)\n");
                for (port, desc) in interfaces(ports) {
                    let at = Endpoint { node: device, port };
                    if let Some(cfg) = project.hsrp_interface(at, false) {
                        let _ = writeln!(
                            output,
                            "{} group {} virtual IP {} priority {} preempt {} state {:?}",
                            desc.name,
                            cfg.group,
                            cfg.virtual_ip(),
                            cfg.priority,
                            cfg.preempt,
                            runtime.role(at)
                        );
                    }
                }
            }
            _ => return Err(rejected()),
        }
        Ok(Reply { output })
    }
}

pub(super) fn write_hsrp(output: &mut String, project: &Project, port: Endpoint, startup: bool) {
    if let Some(cfg) = project.hsrp_interface(port, startup) {
        let _ = writeln!(
            output,
            " standby {} ip {}\n standby {} priority {}",
            cfg.group,
            cfg.virtual_ip(),
            cfg.group,
            cfg.priority
        );
        if cfg.preempt {
            let _ = writeln!(output, " standby {} preempt", cfg.group);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile};
    #[test]
    fn process_commands_update_typed_interfaces_and_hsrp() {
        let mut project = Project::default();
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        let mut cli = Session::default();
        for cmd in [
            "enable",
            "conf t",
            "int g0/0",
            "ip address 10.0.0.1 255.255.255.0",
            "standby 1 ip 10.0.0.254",
            "standby 1 priority 120",
            "standby 1 preempt",
            "exit",
            "int g0/1",
            "ip address 20.0.0.1 255.255.255.0",
            "exit",
            "router ospf 1",
            "network 10.0.0.0 0.0.0.255 area 0",
            "network 20.0.0.0 0.0.0.255 area 5",
            "passive-interface g0/1",
            "exit",
            "router eigrp 7",
            "network 10.0.0.0 0.0.0.255",
            "network 20.0.0.0 0.0.0.255",
            "passive-interface g0/1",
            "end",
        ] {
            cli.execute(&mut project, router, cmd)
                .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
        }
        let left = Endpoint {
            node: router,
            port: 0,
        };
        let right = Endpoint {
            node: router,
            port: 1,
        };
        assert_eq!(
            project
                .ospf_interface(left, ospf::Version::V2, false)
                .unwrap()
                .area,
            0
        );
        assert_eq!(
            project
                .ospf_interface(right, ospf::Version::V2, false)
                .unwrap()
                .mode,
            ospf::Mode::Passive
        );
        assert_eq!(project.eigrp_interface(left, false).unwrap().asn.get(), 7);
        assert_eq!(
            project.eigrp_interface(right, false).unwrap().mode,
            eigrp::Mode::Passive
        );
        assert_eq!(project.hsrp_interface(left, false).unwrap().priority, 120);
        assert!(project.hsrp_interface(left, false).unwrap().preempt);
        let snapshot = project.clone();
        let text = super::super::export_config(&project, router, false).unwrap();
        super::super::preflight_config(&project, router, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, snapshot);
    }
}
