//! Tagged IPv4 interfaces in the virtual console, not host networking.
use super::*;
use netlab_topology::{
    Medium, Ports,
    subinterface::{Config, Id, Interface},
};

pub(super) fn parse_id(ports: Ports, profile: Profile, token: Token<'_>) -> Result<Id, Error> {
    let bad = || Error::new(ErrorKind::InvalidInterface, token.column);
    if profile != Profile::Router {
        return Err(Error::new(ErrorKind::UnsupportedInterface, token.column));
    }
    let (parent, tag) = token.text.rsplit_once('.').ok_or_else(bad)?;
    let parent = resolve_interface(ports, parent).ok_or_else(bad)?;
    if !ports
        .get(parent)
        .is_some_and(|p| p.medium == Medium::Copper)
    {
        return Err(Error::new(ErrorKind::UnsupportedInterface, token.column));
    }
    let vlan = parse_tag(tag, token.column + token.text.len() - tag.len())?;
    Ok(Id { parent, vlan })
}

fn parse_tag(text: &str, column: usize) -> Result<VlanId, Error> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse::<u16>().ok().and_then(VlanId::new))
        .flatten()
        .ok_or(Error::new(ErrorKind::InvalidVlan, column))
}

pub(super) fn set_address(
    project: &mut Project,
    device: NodeId,
    id: Id,
    address: Option<HostIpv4>,
    column: usize,
) -> Result<(), Error> {
    let mut next = project
        .subinterfaces(device, false)
        .cloned()
        .unwrap_or_default();
    let err = |_| Error::new(ErrorKind::ConfigurationRejected, column);
    if let Some(ipv4) = address {
        next.set(Interface { id, ipv4 }).map_err(err)?;
    } else {
        next.remove(id);
    }
    project
        .cli_set_running_subinterfaces(device, next)
        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, column))
}

impl Session {
    pub(super) fn configure_dot1q(
        &mut self,
        project: &Project,
        device: NodeId,
        tag: Token<'_>,
    ) -> Result<(), Error> {
        let Mode::Subinterface(id) = self.mode else {
            return Err(Error::new(ErrorKind::UnknownCommand, tag.column));
        };
        let node = project
            .node(device)
            .filter(|n| n.profile == Profile::Router)
            .ok_or(Error::new(ErrorKind::UnsupportedInterface, tag.column))?;
        if !node
            .ports()
            .get(id.parent)
            .is_some_and(|p| p.medium == Medium::Copper)
        {
            return Err(Error::new(ErrorKind::UnsupportedInterface, tag.column));
        }
        if parse_tag(tag.text, tag.column)? != id.vlan {
            return Err(Error::new(ErrorKind::InvalidVlan, tag.column));
        }
        self.dot1q = Some((device, id));
        Ok(())
    }

    pub(super) fn incomplete_subinterface(&self, project: &Project, device: NodeId) -> bool {
        matches!(self.mode, Mode::Subinterface(id) if project.subinterfaces(device, false)
            .and_then(|cfg| cfg.get(id)).is_none())
    }

    pub(super) fn subinterface_address(
        &mut self,
        project: &mut Project,
        device: NodeId,
        id: Id,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<(), Error> {
        let existing = project
            .subinterfaces(device, false)
            .and_then(|cfg| cfg.get(id))
            .is_some();
        let address = if op == Op::Address {
            if !existing && self.dot1q != Some((device, id)) {
                return Err(Error::new(ErrorKind::IncompleteCommand, column));
            }
            Some(parse_interface_address(args)?)
        } else {
            None
        };
        set_address(project, device, id, address, column)?;
        if existing {
            self.dot1q = Some((device, id));
        }
        Ok(())
    }
}

pub(super) fn write_config(output: &mut String, ports: Ports, config: &Config) {
    for entry in config.interfaces() {
        let Some(port) = ports.get(entry.id.parent) else {
            continue;
        };
        let vlan = u16::from(entry.id.vlan);
        let _ = writeln!(
            output,
            "interface {}.{vlan}\n encapsulation dot1Q {vlan}\n ip address {} {}\n exit",
            port.name,
            entry.ipv4.address(),
            dotted_mask(entry.ipv4.prefix())
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, EquipmentModel, Position};

    #[test]
    fn console_edits_tagged_interfaces_and_round_trips_only_valid_configuration() {
        let mut project = Project::default();
        let Applied::NodeAdded(router) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Router4331,
                name: "R1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let mut cli = Session::default();
        let exec = |cli: &mut Session, p: &mut Project, line: &str| cli.execute(p, router, line);
        for line in ["enable", "configure terminal", "interface g0/0/0.10"] {
            exec(&mut cli, &mut project, line).unwrap();
        }
        let no_lane = project.clone();
        assert_eq!(
            cli.prompt(&project, router).as_deref(),
            Some("R1(config-subif)#")
        );
        assert_eq!(
            exec(&mut cli, &mut project, "ip address 192.0.2.1 255.255.255.0")
                .unwrap_err()
                .kind,
            ErrorKind::IncompleteCommand
        );
        assert_eq!(
            exec(&mut cli, &mut project, "encapsulation dot1Q 20")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidVlan
        );
        assert!(exec(&mut cli, &mut project, "encapsulation dot1Q 10 native").is_err());
        assert!(exec(&mut cli, &mut project, "shutdown").is_err());
        assert_eq!(
            cli.suggestions(&project, router, "encapsulation dot1q "),
            ["10"]
        );
        exec(&mut cli, &mut project, "encapsulation dot1Q 10").unwrap();
        assert_eq!(project, no_lane);
        for line in [
            "ip address 192.0.2.1 255.255.255.0",
            "interface g0/0/0.20",
            "encapsulation dot1Q 20",
        ] {
            exec(&mut cli, &mut project, line).unwrap();
        }
        let one_lane = project.clone();
        assert!(exec(&mut cli, &mut project, "ip address 192.0.2.2 255.255.255.0").is_err());
        assert_eq!(project, one_lane);
        for line in [
            "ip address 198.51.100.1 255.255.255.0",
            "end",
            "write memory",
        ] {
            exec(&mut cli, &mut project, line).unwrap();
        }
        let full = project.clone();
        let shown = exec(&mut cli, &mut project, "show interfaces")
            .unwrap()
            .output;
        assert!(shown.contains("GigabitEthernet0/0/0.10 dot1Q IPv4 192.0.2.1/24"));
        let canonical = export_config(&project, router, false).unwrap();
        assert!(canonical.contains("interface GigabitEthernet0/0/0.20\n encapsulation dot1Q 20\n"));
        assert!(
            preflight_config(
                &project,
                router,
                "interface g0/0/0.20\n encapsulation dot1Q 20\n exit"
            )
            .is_err()
        );
        for line in ["configure terminal", "no interface g0/0/0.20", "end"] {
            exec(&mut cli, &mut project, line).unwrap();
        }
        assert_eq!(
            project
                .subinterfaces(router, false)
                .unwrap()
                .interfaces()
                .len(),
            1
        );
        assert_eq!(
            project.subinterfaces(router, true),
            full.subinterfaces(router, true)
        );
        preflight_config(&project, router, &canonical)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, full);
        preflight_config(&project, router, "hostname R1")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert!(project.subinterfaces(router, false).is_none());
        assert_eq!(
            project.subinterfaces(router, true),
            full.subinterfaces(router, true)
        );
        exec(&mut cli, &mut project, "reload").unwrap();
        assert_eq!(
            project.subinterfaces(router, false),
            full.subinterfaces(router, false)
        );
        assert_eq!(
            project.enabled(
                Endpoint {
                    node: router,
                    port: 0
                },
                false
            ),
            Some(true)
        );

        let switch = crate::tests::add(&mut project, Profile::Switch);
        let mut switch_cli = Session::default();
        for line in ["enable", "configure terminal"] {
            switch_cli.execute(&mut project, switch, line).unwrap();
        }
        assert!(
            switch_cli
                .execute(&mut project, switch, "interface fa0/1.10")
                .is_err()
        );
        assert_eq!(switch_cli.mode(), Mode::Global);
    }
}
