use super::*;
use netlab_topology::{
    rip::{Config, Version},
    routing::Network,
};

fn classful(address: Ipv4Addr) -> Option<Network> {
    let prefix = match address.octets()[0] {
        1..=126 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => return None,
    };
    Network::containing(address, prefix)
}

fn selector(token: Token<'_>) -> Result<Network, Error> {
    let invalid = || Error::new(ErrorKind::InvalidIpv4, token.column);
    if let Some((address, prefix)) = token.text.split_once('/') {
        let address: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        if !(HostIpv4::valid_address(address) || address.is_unspecified()) {
            return Err(invalid());
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| Error::new(ErrorKind::InvalidMask, token.column))?;
        return Network::new(address, prefix).ok_or_else(invalid);
    }
    classful(parse_ipv4(token)?).ok_or_else(invalid)
}

pub(super) fn write_config(output: &mut String, ports: netlab_topology::Ports, config: &Config) {
    output.push_str(match config.version() {
        Version::V1 => "router rip\n version 1\n",
        Version::V2 => "router rip\n version 2\n no auto-summary\n",
    });
    for &network in config.networks() {
        let address = network.address();
        if classful(address) == Some(network) {
            let _ = writeln!(output, " network {address}");
        } else {
            let _ = writeln!(output, " network {address}/{}", network.prefix());
        }
    }
    for &port in config.passive_ports() {
        if let Some(name) = descriptor_name(ports, port) {
            let _ = writeln!(output, " passive-interface {name}");
        }
    }
    output.push_str(" exit\n");
}

impl Session {
    pub(super) fn execute_rip(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<(), Error> {
        let rejected = Error::new(ErrorKind::ConfigurationRejected, column);
        let old = project.rip_config(device, false).cloned();
        if op == Op::RipEnter {
            if old.is_none() {
                project
                    .cli_set_running_rip_config(device, Some(Config::default()))
                    .map_err(|_| rejected)?;
            }
            self.mode = Mode::Rip;
            return Ok(());
        }
        if op == Op::RipRemove {
            return project
                .cli_set_running_rip_config(device, None)
                .map_err(|_| rejected);
        }
        let old = old.ok_or(rejected)?;
        let mut networks = old.networks().to_vec();
        let mut passive = old.passive_ports().to_vec();
        let mut version = old.version();
        match op {
            Op::RipVersion => {
                version = match args[0].text {
                    "1" => Version::V1,
                    "2" => Version::V2,
                    _ => return Err(Error::new(ErrorKind::UnexpectedArgument, args[0].column)),
                };
            }
            Op::RipClassless if version == Version::V2 => return Ok(()),
            Op::RipClassless => return Err(rejected),
            Op::RipNetwork | Op::RipUnnetwork => {
                let network = selector(args[0])?;
                if op == Op::RipUnnetwork {
                    networks.retain(|&row| row != network);
                } else if !networks.contains(&network) {
                    networks.push(network);
                }
            }
            Op::RipPassive | Op::RipUnpassive => {
                let token = args[0];
                let port = project
                    .node(device)
                    .and_then(|n| resolve_interface(n.ports(), token.text))
                    .ok_or(Error::new(ErrorKind::InvalidInterface, token.column))?;
                if op == Op::RipUnpassive {
                    passive.retain(|&row| row != port);
                } else if !passive.contains(&port) {
                    passive.push(port);
                }
            }
            _ => return Err(rejected),
        }
        let config = Config::with_version(version, networks, passive).ok_or(rejected)?;
        project
            .cli_set_running_rip_config(device, Some(config))
            .map_err(|_| rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::add;

    #[test]
    fn router_rip_is_classless_and_imports_transactionally_without_changing_startup() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        let commands = [
            "enable",
            "configure terminal",
            "router rip",
            "version 2",
            "no auto-summary",
            "network 10.1.2.3",
            "network 192.0.2.0/26",
            "passive-interface g0/0",
            "end",
        ];
        for command in commands {
            cli.execute(&mut project, device, command).unwrap();
        }
        let config = project.rip_config(device, false).unwrap();
        assert!(config.matches("10.55.0.1".parse().unwrap()));
        assert!(config.matches("192.0.2.63".parse().unwrap()));
        assert!(!config.matches("192.0.2.64".parse().unwrap()));
        let cold = cli.execute(&mut project, device, "show ip route").unwrap();
        assert!(cold.output.contains("has not started"));
        let live = cli
            .execute_with_runtime(
                &mut project,
                device,
                "show ip route",
                None,
                Some(&[
                    RipRoute {
                        destination: Network::new("192.0.2.0".parse().unwrap(), 26).unwrap(),
                        next_hop: "10.0.0.2".parse().unwrap(),
                        port: 0,
                        metric: 2,
                    },
                    RipRoute {
                        destination: Network::new("198.51.100.0".parse().unwrap(), 24).unwrap(),
                        next_hop: "10.0.0.2".parse().unwrap(),
                        port: 0,
                        metric: 16,
                    },
                ]),
            )
            .unwrap();
        assert!(live.output.contains("R  192.0.2.0/26 [120/2] via 10.0.0.2"));
        assert!(live.output.contains("R! 198.51.100.0/24 [120/16]"));
        let dump = export_config(&project, device, false).unwrap();
        assert!(dump.contains(" network 10.0.0.0\n"));
        assert!(dump.contains(" network 192.0.2.0/26\n"));
        assert!(dump.contains(" passive-interface GigabitEthernet0/0\n"));
        let peer = add(&mut project, Profile::Router);
        let plan = preflight_config(&project, peer, &dump).unwrap();
        plan.apply(&mut project).unwrap();
        assert_eq!(
            project.rip_config(peer, false),
            project.rip_config(device, false)
        );
        assert!(project.rip_config(peer, true).is_none());
        let unchanged = project.clone();
        assert!(preflight_config(&project, peer, "router rip\n version 3\n exit").is_err());
        assert!(preflight_config(&project, switch, "router rip\n exit").is_err());
        assert_eq!(project, unchanged);
        cli.execute(&mut project, device, "write memory").unwrap();
        cli.execute(&mut project, device, "configure terminal")
            .unwrap();
        cli.execute(&mut project, device, "no router rip").unwrap();
        assert!(project.rip_config(device, false).is_none());
        assert!(project.rip_config(device, true).is_some());
    }

    #[test]
    fn router_rip_version_switches_and_restores_startup_without_dropping_selectors() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let peer = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "router rip",
            "version 1",
            "network 172.16.0.0",
            "passive-interface g0/0",
            "end",
            "write memory",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        let v1 = project.rip_config(router, false).unwrap().clone();
        assert_eq!(v1.version(), Version::V1);
        assert!(
            cli.execute(&mut project, router, "show ip route")
                .unwrap()
                .output
                .contains("RIPv1 enabled")
        );
        let saved = export_config(&project, router, true).unwrap();
        assert!(saved.contains(" version 1\n"));
        assert!(!saved.contains("auto-summary"));
        preflight_config(&project, peer, &saved)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.rip_config(peer, false), Some(&v1));
        for line in ["configure terminal", "router rip", "version 2", "end"] {
            cli.execute(&mut project, router, line).unwrap();
        }
        let v2 = project.rip_config(router, false).unwrap();
        assert_eq!(v2.version(), Version::V2);
        assert_eq!(v2.networks(), v1.networks());
        assert_eq!(v2.passive_ports(), v1.passive_ports());
        assert_eq!(project.rip_config(router, true), Some(&v1));
        assert!(
            export_config(&project, router, false)
                .unwrap()
                .contains(" no auto-summary\n")
        );
        project.restore_startup(router).unwrap();
        assert_eq!(project.rip_config(router, false), Some(&v1));
    }
}
