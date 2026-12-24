//! Generate untouched CNL fixtures; verify read-only results through saved virtual links.
#[path = "support/stage13_snmp_lab.rs"]
mod lab;

use netlab_packet_core::{
    Action, Drop,
    snmp::{self, Object, OperStatus, Value},
};
use netlab_topology::{NodeId, Project};
use std::{fs, io::Cursor, num::NonZeroU16, path::PathBuf};

fn check(project: &Project, [pc, server]: [NodeId; 2], enabled: bool, gateway: bool) {
    let query = snmp::query(project, pc, server, Object::SystemName).unwrap();
    if !enabled {
        assert!(query.request.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
        assert!(query.reply.is_none() && query.value.is_none());
        return;
    }
    assert!(query.request.received.is_some());
    let reply = query.reply.unwrap();
    if !gateway {
        assert!(reply.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::OffSubnet,
                ..
            }
        )));
        assert!(reply.received.is_none() && query.value.is_none());
        return;
    }
    assert!(reply.received.is_some());
    assert_eq!(query.value, Some(Value::Name("Статус")));
    for (object, expected) in [
        (Object::InterfaceCount, Value::Count(1)),
        (
            Object::InterfaceAdmin(NonZeroU16::MIN),
            Value::AdminUp(true),
        ),
        (
            Object::InterfaceOper(NonZeroU16::MIN),
            Value::OperStatus(OperStatus::Up),
        ),
        (
            Object::InterfaceOper(NonZeroU16::MAX),
            Value::NoSuchInstance,
        ),
    ] {
        assert_eq!(
            snmp::query(project, pc, server, object).unwrap().value,
            Some(expected)
        );
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (name, enabled, gateway) in [
        ("snmp-routed.cnl", true, true),
        ("snmp-disabled.cnl", false, true),
        ("snmp-no-return.cnl", true, false),
    ] {
        let (project, nodes) = lab::build(enabled, gateway);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        check(&reopened, nodes, enabled, gateway);
        assert_eq!(reopened, project);
        reopened.restore_startup(nodes[1]).unwrap();
        check(&reopened, nodes, true, true);
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!(
            "{} (restored: name, count, enabled and link)",
            path.display()
        );
    }
    Ok(())
}
