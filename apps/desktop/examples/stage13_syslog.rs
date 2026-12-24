//! Generate verified cold CNL fixtures; use a new directory.
#[path = "support/stage13_syslog_lab.rs"]
mod lab;

use netlab_packet_core::{
    Action, Drop,
    syslog::{Journal, Message, Outcome, send},
};
use std::{fs, io::Cursor, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (enabled, route, name) in [
        (true, true, "syslog-routed.cnl"),
        (false, true, "syslog-disabled.cnl"),
        (true, false, "syslog-no-forward.cnl"),
    ] {
        let (project, pc, server) = lab::build(enabled, route);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        let message = Message {
            facility: 16,
            severity: 4,
            host: "virtual-pc",
            app: "NetLab",
            id: "LAB",
            text: "Учебное событие",
        };
        let delivery = send(&reopened, pc, server, message)
            .map_err(|why| format!("deliver from reopened fixture: {why:?}"))?;
        let mut journal = Journal::default();
        if enabled && route {
            assert!(delivery.datagram.received.is_some());
            assert!(journal.observe(delivery));
            let filtered = send(
                &reopened,
                pc,
                server,
                Message {
                    severity: 5,
                    ..message
                },
            )
            .map_err(|why| format!("verify filter: {why:?}"))?;
            assert!(filtered.datagram.received.is_some());
            assert_eq!(
                filtered.outcome,
                Outcome::Filtered {
                    severity: 5,
                    maximum: 4
                }
            );
            assert!(!journal.observe(filtered));
            assert_eq!(journal.rows(server).count(), 1);
        } else {
            assert_eq!(delivery.outcome, Outcome::NotDelivered);
            let expected = if route {
                Drop::UdpPortUnbound
            } else {
                Drop::OffSubnet
            };
            assert!(
                delivery
                    .datagram
                    .trace
                    .iter()
                    .any(|entry| matches!(entry.action,
                        Action::Dropped { reason, .. } if reason == expected
                    ))
            );
            assert!(!journal.observe(delivery));
            assert_eq!(journal.rows(server).count(), 0);
        }
        assert_eq!(reopened, project);
        reopened.restore_startup(pc).unwrap();
        reopened.restore_startup(server).unwrap();
        assert_eq!(reopened.host_gateway(server, false), None);
        let recovered = send(&reopened, pc, server, message)
            .map_err(|why| format!("verify restored startup: {why:?}"))?;
        let Outcome::Accepted(row) = recovered.outcome else {
            return Err("startup did not recover Syslog".into());
        };
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!(
            "{} (restored: accepted at {} ticks)",
            path.display(),
            row.delivery_ticks.0
        );
    }
    Ok(())
}
