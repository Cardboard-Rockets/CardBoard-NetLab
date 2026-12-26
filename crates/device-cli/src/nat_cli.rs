//! IOS-style NAT administration and a bounded draft for configurations that
//! need multiple commands before they can become a valid typed policy.
use super::{
    Error, ErrorKind, Mode, Op, Reply, RuntimeView, Session, Token, parse_ipv4, parse_mask,
};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, NodeId, Profile, Project, acl,
    nat::{Config, Dynamic, Mapping, Side},
    routing::Network,
};
use std::{collections::BTreeMap, fmt::Write as _, net::Ipv4Addr, num::NonZeroU16};

#[derive(Clone, Debug, Default)]
pub(super) struct Draft {
    base: Option<Config>,
    roles: BTreeMap<u16, Side>,
    mappings: Vec<Mapping>,
    dynamic: Option<Dynamic>,
    pools: BTreeMap<String, Vec<Ipv4Addr>>,
}
impl Draft {
    fn from_config(cfg: Option<Config>) -> Self {
        let mut draft = Self::default();
        if let Some(config) = &cfg {
            draft.roles.extend(config.ports());
            draft.mappings = config.static_maps().to_vec();
            draft.dynamic = config.dynamic().cloned();
        }
        draft.base = cfg;
        draft
    }

    fn install(&mut self, project: &mut Project, node: NodeId, col: usize) -> Result<bool, Error> {
        let inside = self
            .roles
            .iter()
            .filter_map(|(&port, &side)| (side == Side::Inside).then_some(port))
            .collect::<Vec<_>>();
        let outside = self
            .roles
            .iter()
            .filter_map(|(&port, &side)| (side == Side::Outside).then_some(port))
            .collect::<Vec<_>>();
        let complete = !inside.is_empty()
            && !outside.is_empty()
            && (!self.mappings.is_empty() || self.dynamic.is_some());
        let config = if complete {
            Some(
                Config::new(inside, outside, self.mappings.clone(), self.dynamic.clone())
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, col))?,
            )
        } else {
            None
        };
        project
            .cli_set_running_nat(node, config.clone())
            .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, col))?;
        self.base = config;
        Ok(complete)
    }
}

impl Op {
    pub(super) fn is_nat_command(self) -> bool {
        matches!(
            self,
            Self::NatRole(..)
                | Self::NatStatic(_)
                | Self::NatPool
                | Self::NatPoolApply
                | Self::NatDynamicPool
                | Self::NatDynamicPat
                | Self::NatDynamicClear
                | Self::ShowNatTranslations
                | Self::ShowNatStatistics
        )
    }
}

fn parse_network(token: Token<'_>) -> Result<Network, Error> {
    let rejected = || Error::new(ErrorKind::ConfigurationRejected, token.column);
    let (addr, prefix) = token.text.split_once('/').ok_or_else(rejected)?;
    Network::new(
        addr.parse().map_err(|_| rejected())?,
        prefix.parse().map_err(|_| rejected())?,
    )
    .ok_or_else(rejected)
}

impl Session {
    pub(super) fn execute_nat(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        view: RuntimeView<'_>,
    ) -> Result<Reply, Error> {
        let col = args.first().map_or(1, |arg| arg.column);
        let reject = || Error::new(ErrorKind::ConfigurationRejected, col);
        if !project
            .node(device)
            .is_some_and(|n| n.profile == Profile::Router)
        {
            return Err(reject());
        }
        let mut output = String::new();
        if matches!(op, Op::ShowNatTranslations | Op::ShowNatStatistics) {
            if let Some(config) = project.nat(device, false) {
                let _ = writeln!(
                    output,
                    "NAT configured: {} static mappings, dynamic {:?}",
                    config.static_maps().len(),
                    config.dynamic()
                );
                for map in config.static_maps() {
                    let _ = writeln!(output, "static {} -> {}", map.inside, map.translated);
                }
                for (port, side) in config.ports() {
                    let desc = super::device_interface_name(project, device, port).unwrap_or("?");
                    let _ = writeln!(output, "{desc}: {side:?}");
                }
            } else {
                output.push_str("NAT not configured.\n");
            }
            for row in view.packet_trace.unwrap_or(&self.diagnostic_trace) {
                if let netlab_packet_core::Action::NatTranslated { at, translation } = row.action
                    && at.node == device
                {
                    let _ = writeln!(
                        output,
                        "{:?} {:?} {}:{} -> {}:{}",
                        translation.direction,
                        translation.transport,
                        translation.before.address,
                        translation.before.port,
                        translation.after.address,
                        translation.after.port
                    );
                }
            }
            output.push_str("Dynamic rows reflect translation events in the latest probe, not a persistent flow table.\n");
            return Ok(Reply { output });
        }
        let current = project.nat(device, false).cloned();
        let mut draft = self
            .nat_draft
            .as_ref()
            .filter(|(id, draft)| *id == device && draft.base == current)
            .map_or_else(|| Draft::from_config(current), |(_, draft)| draft.clone());
        match op {
            Op::NatRole(side, enabled) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(reject());
                };
                let end = Endpoint { node: device, port };
                if project.interface_ipv4(end, false).is_none() {
                    return Err(reject());
                }
                if enabled {
                    draft.roles.insert(port, side);
                } else if draft.roles.get(&port) == Some(&side) {
                    draft.roles.remove(&port);
                } else {
                    return Err(reject());
                }
            }
            Op::NatStatic(enabled) => {
                let inside = parse_ipv4(args[0])?;
                let translated = parse_ipv4(args[1])?;
                let mapping = Mapping { inside, translated };
                if enabled {
                    if draft
                        .mappings
                        .iter()
                        .any(|row| row.inside == inside || row.translated == translated)
                        && !draft.mappings.contains(&mapping)
                    {
                        return Err(reject());
                    }
                    if !draft.mappings.contains(&mapping) {
                        draft.mappings.push(mapping);
                    }
                    if draft.mappings.len() > netlab_topology::nat::MAX_STATIC
                        || inside == translated
                    {
                        return Err(reject());
                    }
                } else {
                    let old = draft.mappings.len();
                    draft.mappings.retain(|row| *row != mapping);
                    if old == draft.mappings.len() {
                        return Err(reject());
                    }
                }
            }
            Op::NatPool => {
                let name = args[0].text;
                if name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    || !args[3].text.eq_ignore_ascii_case("netmask")
                {
                    return Err(reject());
                }
                let first = u32::from(parse_ipv4(args[1])?);
                let last = u32::from(parse_ipv4(args[2])?);
                let prefix = parse_mask(args[4])?;
                let network =
                    Network::containing(Ipv4Addr::from(first), prefix).ok_or_else(reject)?;
                if first > last
                    || last - first >= netlab_topology::nat::MAX_POOL as u32
                    || !network.contains_host(Ipv4Addr::from(last))
                    || !network.contains_host(Ipv4Addr::from(first))
                {
                    return Err(reject());
                }
                if draft.pools.len() >= 16 && !draft.pools.contains_key(name) {
                    return Err(reject());
                }
                draft
                    .pools
                    .insert(name.into(), (first..=last).map(Ipv4Addr::from).collect());
                self.nat_draft = Some((device, draft));
                return Ok(Reply{output:"NAT pool saved in this CLI draft; select it using ip nat inside source list <ACL> pool <NAME>.\n".into()});
            }
            Op::NatPoolApply => {
                if !args[1].text.eq_ignore_ascii_case("pool")
                    || args
                        .get(3)
                        .is_some_and(|arg| !arg.text.eq_ignore_ascii_case("overload"))
                {
                    return Err(reject());
                }
                let list = project
                    .acl(device, false)
                    .and_then(|cfg| cfg.list(args[0].text))
                    .ok_or_else(reject)?;
                let [rule] = list.rules() else {
                    return Err(reject());
                };
                if list.kind() != acl::Kind::Standard || rule.verdict != acl::Verdict::Permit {
                    return Err(reject());
                }
                let mask = !u32::from(rule.source.wildcard);
                let prefix = mask.leading_ones();
                if mask.count_ones() != prefix {
                    return Err(reject());
                }
                let source =
                    Network::containing(rule.source.address, prefix as u8).ok_or_else(reject)?;
                let addresses = draft.pools.get(args[2].text).cloned().ok_or_else(reject)?;
                draft.dynamic = Some(if args.len() == 4 {
                    let [address] = addresses.as_slice() else {
                        return Err(reject());
                    };
                    Dynamic::Pat {
                        source,
                        address: *address,
                        first_port: NonZeroU16::new(40000).unwrap(),
                        last_port: NonZeroU16::new(40255).unwrap(),
                    }
                } else {
                    Dynamic::Pool { source, addresses }
                });
            }
            Op::NatDynamicPool => {
                let source = parse_network(args[0])?;
                let addresses = args[1]
                    .text
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<Vec<Ipv4Addr>, _>>()
                    .map_err(|_| reject())?;
                if addresses.len() > netlab_topology::nat::MAX_POOL {
                    return Err(reject());
                }
                draft.dynamic = Some(Dynamic::Pool { source, addresses });
            }
            Op::NatDynamicPat => {
                draft.dynamic = Some(Dynamic::Pat {
                    source: parse_network(args[0])?,
                    address: parse_ipv4(args[1])?,
                    first_port: args[2].text.parse().map_err(|_| reject())?,
                    last_port: args[3].text.parse().map_err(|_| reject())?,
                });
            }
            Op::NatDynamicClear => draft.dynamic = None,
            _ => return Err(reject()),
        }
        let complete = draft.install(project, device, col)?;
        self.nat_draft = Some((device, draft));
        if !complete {
            output.push_str("NAT draft inactive: configure both roles and at least one mapping.\n");
        }
        Ok(Reply { output })
    }
}
pub(super) fn write_port(output: &mut String, project: &Project, end: Endpoint, startup: bool) {
    if let Some(side) = project
        .nat(end.node, startup)
        .and_then(|cfg| cfg.side(end.port))
    {
        let _ = writeln!(
            output,
            " ip nat {}",
            if side == Side::Inside {
                "inside"
            } else {
                "outside"
            }
        );
    }
}
pub(super) fn write_rules(output: &mut String, project: &Project, node: NodeId, startup: bool) {
    if let Some(config) = project.nat(node, startup) {
        for map in config.static_maps() {
            let _ = writeln!(
                output,
                "ip nat inside source static {} {}",
                map.inside, map.translated
            );
        }
        match config.dynamic() {
            Some(Dynamic::Pool { source, addresses }) => {
                let addresses = addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let _ = writeln!(
                    output,
                    "ip nat dynamic pool {}/{} {addresses}",
                    source.address(),
                    source.prefix()
                );
            }
            Some(Dynamic::Pat {
                source,
                address,
                first_port,
                last_port,
            }) => {
                let _ = writeln!(
                    output,
                    "ip nat dynamic pat {}/{} {address} {first_port} {last_port}",
                    source.address(),
                    source.prefix()
                );
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position};

    #[test]
    fn ios_nat_draft_installs_static_and_acl_pool_and_preserves_saved_config() {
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
            "ip nat inside",
            "exit",
            "int g0/1",
            "ip address 192.0.2.1 255.255.255.0",
            "ip nat outside",
            "exit",
            "ip nat inside source static 10.0.0.10 192.0.2.10",
            "access-list 1 permit 10.0.0.0 0.0.0.255",
            "ip nat pool PUBLIC 192.0.2.100 192.0.2.101 netmask 255.255.255.0",
            "ip nat inside source list 1 pool PUBLIC",
            "end",
        ] {
            cli.execute(&mut project, router, cmd)
                .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
        }
        let nat = project.nat(router, false).unwrap();
        assert_eq!(nat.side(0), Some(Side::Inside));
        assert_eq!(nat.side(1), Some(Side::Outside));
        assert_eq!(nat.static_maps().len(), 1);
        let Some(Dynamic::Pool { addresses, .. }) = nat.dynamic() else {
            panic!()
        };
        assert_eq!(addresses.len(), 2);
        let snapshot = project.clone();
        let text = super::super::export_config(&project, router, false).unwrap();
        super::super::preflight_config(&project, router, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, snapshot);
        let show = cli
            .execute(&mut project, router, "show ip nat translations")
            .unwrap()
            .output;
        assert!(show.contains("10.0.0.10 -> 192.0.2.10"));
        cli.execute(&mut project, router, "conf t").unwrap();
        assert!(
            cli.execute(
                &mut project,
                router,
                "ip nat inside source static 10.0.0.10 192.0.2.11"
            )
            .is_err()
        );
        assert_eq!(project, snapshot);
    }
}
