//! Typed read-only SNMP teaching view of one explicitly selected virtual node.
//! This is an application model, not an SNMP wire codec or a network client.

use netlab_topology::{Endpoint, LinkState, Medium, NodeId, Project};
use std::num::NonZeroU16;
mod exchange;
pub use exchange::{Exchange, ExchangeError, SERVICE_PORT, query};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Object {
    SystemName,
    InterfaceCount,
    InterfaceAdmin(NonZeroU16),
    InterfaceOper(NonZeroU16),
}

impl Object {
    /// Only known objects and canonical decimal, one-based row indices.
    pub fn parse_oid(value: &str) -> Option<Self> {
        if value.len() > 40 {
            return None;
        }
        match value {
            "1.3.6.1.2.1.1.5.0" => Some(Self::SystemName),
            "1.3.6.1.2.1.2.1.0" => Some(Self::InterfaceCount),
            _ => {
                let (prefix, row) = value.rsplit_once('.')?;
                if !row.starts_with(|c: char| matches!(c, '1'..='9'))
                    || !row.bytes().all(|c| c.is_ascii_digit())
                {
                    return None;
                }
                let row = row.parse::<NonZeroU16>().ok()?;
                match prefix {
                    "1.3.6.1.2.1.2.2.1.7" => Some(Self::InterfaceAdmin(row)),
                    "1.3.6.1.2.1.2.2.1.8" => Some(Self::InterfaceOper(row)),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperStatus {
    Up,
    Down,
    LowerLayerDown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value<'a> {
    Name(&'a str),
    Count(usize),
    AdminUp(bool),
    OperStatus(OperStatus),
    NoSuchInstance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    UnknownNode,
    PoweredOff,
}

/// Reads one configured object. No changes are made to project or simulator state.
pub fn get(project: &Project, node: NodeId, object: Object) -> Result<Value<'_>, Problem> {
    let device = project.node(node).ok_or(Problem::UnknownNode)?;
    if project.powered(node) != Some(true) {
        return Err(Problem::PoweredOff);
    }
    let network_ports = || {
        device
            .ports()
            .iter()
            .filter(|(_, port)| port.medium != Medium::Console)
    };
    Ok(match object {
        Object::SystemName => Value::Name(&device.name),
        Object::InterfaceCount => Value::Count(network_ports().count()),
        Object::InterfaceAdmin(index) | Object::InterfaceOper(index) => {
            let port = index.get() - 1;
            let endpoint = Endpoint { node, port };
            if device
                .port(port)
                .is_none_or(|port| port.medium == Medium::Console)
            {
                return Ok(Value::NoSuchInstance);
            }
            if matches!(object, Object::InterfaceAdmin(_)) {
                project
                    .enabled(endpoint, false)
                    .map_or(Value::NoSuchInstance, Value::AdminUp)
            } else {
                project
                    .link_state(endpoint)
                    .map_or(Value::NoSuchInstance, |state| {
                        use LinkState::*;
                        Value::OperStatus(match state {
                            Up => OperStatus::Up,
                            AdminDown | PowerOff | Disconnected => OperStatus::Down,
                            _ => OperStatus::LowerLayerDown,
                        })
                    })
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile};

    #[test]
    fn only_exact_supported_numeric_objects_are_accepted() {
        for (oid, expected) in [
            ("1.3.6.1.2.1.1.5.0", Object::SystemName),
            ("1.3.6.1.2.1.2.1.0", Object::InterfaceCount),
            (
                "1.3.6.1.2.1.2.2.1.7.1",
                Object::InterfaceAdmin(NonZeroU16::MIN),
            ),
            (
                "1.3.6.1.2.1.2.2.1.8.65535",
                Object::InterfaceOper(NonZeroU16::MAX),
            ),
        ] {
            assert_eq!(Object::parse_oid(oid), Some(expected));
        }
        for oid in [
            "1.3.6.1.2.1.2.2.1.8.0",
            "1.3.6.1.2.1.2.2.1.8.01",
            "1.3.6.1.2.1.2.2.1.8.+1",
            "1.3.6.1.2.1.2.2.1.8.65536",
            "1.3.6.1.2.1.1.5",
            "1.3.6.1.2.1.1.5.0 ",
            "1.3.6.1.2.1.1.5.0.1",
            "1.3.6.1.2.1.1.42.0",
        ] {
            assert_eq!(Object::parse_oid(oid), None, "{oid}");
        }
    }

    #[test]
    fn admin_and_operational_state_are_distinct_and_read_only() {
        let mut project = Project::default();
        let mut add = |name: &str, x| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Computer,
                    name: name.into(),
                    position: Position { x, y: 30 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let a = add("Monitor", 30);
        let b = add("Узел", 230);
        let admin = Object::InterfaceAdmin(NonZeroU16::MIN);
        let oper = Object::InterfaceOper(NonZeroU16::MIN);
        assert_eq!(
            get(&project, b.node, Object::SystemName),
            Ok(Value::Name("Узел"))
        );
        assert_eq!(
            get(&project, b.node, Object::InterfaceCount),
            Ok(Value::Count(1))
        );
        assert_eq!(get(&project, b.node, admin), Ok(Value::AdminUp(true)));
        assert_eq!(
            get(&project, b.node, oper),
            Ok(Value::OperStatus(OperStatus::Down))
        );
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
        let snapshot = project.clone();
        assert_eq!(
            get(&project, b.node, oper),
            Ok(Value::OperStatus(OperStatus::Up))
        );
        assert_eq!(
            get(&project, b.node, Object::InterfaceOper(NonZeroU16::MAX)),
            Ok(Value::NoSuchInstance)
        );
        assert_eq!(project, snapshot);
        project.set_power(a.node, false).unwrap();
        assert_eq!(get(&project, b.node, admin), Ok(Value::AdminUp(true)));
        assert_eq!(
            get(&project, b.node, oper),
            Ok(Value::OperStatus(OperStatus::LowerLayerDown))
        );
        assert_eq!(get(&project, a.node, oper), Err(Problem::PoweredOff));
    }
}
