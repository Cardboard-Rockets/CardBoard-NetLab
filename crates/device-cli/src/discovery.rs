//! CDP and LLDP administration inside the virtual device console.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, interfaces};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Medium, NodeId, Project,
    discovery::{Config, Direction, Port, Protocol},
};
use std::fmt::Write as _;

impl Op {
    pub(super) fn is_discovery(self) -> bool {
        matches!(
            self,
            Self::DiscoveryShow(_)
                | Self::DiscoveryGlobal(..)
                | Self::DiscoveryCdpPort(_)
                | Self::DiscoveryLldpTx(_)
                | Self::DiscoveryLldpRx(_)
        )
    }
}

fn describe(d: Direction) -> &'static str {
    match d {
        Direction::Off => "off",
        Direction::Transmit => "transmit only",
        Direction::Receive => "receive only",
        Direction::Both => "transmit and receive",
    }
}

pub(super) fn write_global(output: &mut String, cfg: &Config) {
    if cfg.cdp_enabled {
        output.push_str("cdp run\n");
    }
    if cfg.lldp_enabled {
        output.push_str("lldp run\n");
    }
}

pub(super) fn write_port(output: &mut String, cfg: Port) {
    if cfg.cdp_disabled {
        output.push_str(" no cdp enable\n");
    }
    if !cfg.lldp.sends() {
        output.push_str(" no lldp transmit\n");
    }
    if !cfg.lldp.receives() {
        output.push_str(" no lldp receive\n");
    }
}

impl Session {
    pub(super) fn execute_discovery(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        column: usize,
    ) -> Result<Reply, Error> {
        let rejected = Error::new(ErrorKind::ConfigurationRejected, column);
        let mut cfg = project
            .discovery(device, false)
            .cloned()
            .unwrap_or_default();
        let ports = project.node(device).ok_or(rejected)?.ports();
        match op {
            Op::DiscoveryShow(protocol) => {
                let (name, enabled) = match protocol {
                    Protocol::Cdp => ("CDP", cfg.cdp_enabled),
                    Protocol::Lldp => ("LLDP", cfg.lldp_enabled),
                };
                let (interval, hold) = (protocol.interval_seconds(), protocol.hold_seconds());
                let state = if enabled { "enabled" } else { "disabled" };
                let mut output = format!(
                    "{name} configuration (no live neighbors)\nGlobal: {state}; update {interval}s; hold {hold}s\n"
                );
                for (id, desc) in
                    interfaces(ports).filter(|(_, desc)| desc.medium == Medium::Copper)
                {
                    let mode = describe(cfg.direction(protocol, id));
                    let _ = writeln!(output, "{}: {mode}", desc.name);
                }
                return Ok(Reply { output });
            }
            Op::DiscoveryGlobal(protocol, enabled) => match protocol {
                Protocol::Cdp => cfg.cdp_enabled = enabled,
                Protocol::Lldp => cfg.lldp_enabled = enabled,
            },
            Op::DiscoveryCdpPort(_) | Op::DiscoveryLldpTx(_) | Op::DiscoveryLldpRx(_) => {
                let Mode::Interface(id) = self.mode else {
                    return Err(rejected);
                };
                if !ports
                    .get(id)
                    .is_some_and(|desc| desc.medium == Medium::Copper)
                {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, column));
                }
                let mut policy = cfg.port(id);
                match op {
                    Op::DiscoveryCdpPort(enabled) => policy.cdp_disabled = !enabled,
                    Op::DiscoveryLldpTx(enabled) => {
                        policy.lldp = direction(enabled, policy.lldp.receives());
                    }
                    Op::DiscoveryLldpRx(enabled) => {
                        policy.lldp = direction(policy.lldp.sends(), enabled);
                    }
                    _ => return Err(rejected),
                }
                cfg.set_port(id, policy);
            }
            _ => return Err(rejected),
        }
        project
            .cli_set_running_discovery(device, cfg)
            .map_err(|_| rejected)?;
        Ok(Reply::default())
    }
}

fn direction(tx: bool, rx: bool) -> Direction {
    match (tx, rx) {
        (true, true) => Direction::Both,
        (true, false) => Direction::Transmit,
        (false, true) => Direction::Receive,
        (false, false) => Direction::Off,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::Profile;

    #[test]
    fn router_copper_discovery_commands_save_restore_and_refuse_serial() {
        let mut p = Project::default();
        let node = add(&mut p, Profile::Router);
        let mut cli = Session::default();
        let show = cli.execute(&mut p, node, "show lldp").unwrap().output;
        assert!(show.contains("configuration (no live neighbors)"));
        assert!(show.contains("Global: disabled; update 30s; hold 120s"));
        for line in [
            "enable",
            "configure terminal",
            "cdp run",
            "lldp run",
            "interface GigabitEthernet0/0",
            "no cdp enable",
            "no lldp transmit",
            "exit",
            "interface Serial0/0",
        ] {
            cli.execute(&mut p, node, line).unwrap();
        }
        let configured = p.discovery(node, false).unwrap().clone();
        assert_eq!(configured.direction(Protocol::Cdp, 0), Direction::Off);
        assert_eq!(configured.direction(Protocol::Lldp, 0), Direction::Receive);
        assert!(p.discovery(node, true).is_none());
        let before = p.clone();
        let e = cli.execute(&mut p, node, "no lldp receive").unwrap_err();
        assert_eq!(e.kind, ErrorKind::UnsupportedInterface);
        assert_eq!(p, before);
        for line in [
            "end",
            "write memory",
            "configure terminal",
            "no lldp run",
            "interface GigabitEthernet0/0",
            "lldp transmit",
            "no lldp receive",
            "end",
        ] {
            cli.execute(&mut p, node, line).unwrap();
        }
        assert_eq!(
            p.discovery(node, false).unwrap().port(0).lldp,
            Direction::Transmit
        );
        assert_eq!(
            p.discovery(node, false)
                .unwrap()
                .direction(Protocol::Lldp, 0),
            Direction::Off
        );
        assert_eq!(p.discovery(node, true), Some(&configured));
        cli.execute(&mut p, node, "reload").unwrap();
        assert_eq!(p.discovery(node, false), Some(&configured));
        let show = cli.execute(&mut p, node, "show lldp").unwrap().output;
        assert!(show.contains("GigabitEthernet0/0: receive only"));
    }

    #[test]
    fn config_preview_round_trips_disabled_overrides_and_legacy_load_clears_running_only() {
        let mut project = Project::default();
        let sw = add(&mut project, Profile::Switch);
        let legacy = export_config(&project, sw, false).unwrap();
        let mut source = project.clone();
        let mut cfg = Config::default();
        cfg.cdp_enabled = true;
        cfg.set_port(
            0,
            Port {
                cdp_disabled: true,
                lldp: Direction::Off,
            },
        );
        source.set_running_discovery(sw, cfg.clone()).unwrap();
        let text = export_config(&source, sw, false).unwrap();
        assert!(text.contains("cdp run\n"));
        assert!(!text.contains("lldp run"));
        assert!(text.contains(" no cdp enable\n no lldp transmit\n no lldp receive"));
        let plan = preflight_config(&project, sw, &text).unwrap();
        assert_eq!(plan.after(), text);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.discovery(sw, false), Some(&cfg));
        project.copy_running_to_startup(sw).unwrap();
        let orig = project.clone();
        assert!(
            preflight_config(
                &project,
                sw,
                &text.replace("no cdp enable", "no cdp enable invalid")
            )
            .is_err()
        );
        assert_eq!(project, orig);
        preflight_config(&project, sw, &legacy)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.discovery(sw, false), None);
        assert_eq!(project.discovery(sw, true), Some(&cfg));
    }
}
