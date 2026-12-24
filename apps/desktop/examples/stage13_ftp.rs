//! Export untouched, verified FTP QA fixtures to a new directory.
#[path = "support/stage13_ftp_lab.rs"]
mod lab;

use netlab_packet_core::{
    Action, Drop, Host,
    ftp::{self, Access, Command, DataOperation, LabToken, Reply, TransferOutcome},
    tcp,
};
use netlab_topology::{Endpoint, NodeId, Project, ftp::FileName};
use std::{fs, io::Cursor, num::NonZeroU16, path::PathBuf};

fn checks(project: &Project, pc: NodeId, server: NodeId, enabled: bool, return_path: bool) {
    let hosts = [pc, server].map(|node| {
        let ip = project.host_ipv4(node, false).unwrap();
        Host {
            port: Endpoint { node, port: 0 },
            address: ip.address(),
            prefix: ip.prefix(),
        }
    });
    let socket = tcp::Socket {
        host: hosts[0].port,
        port: NonZeroU16::new(54_000).unwrap(),
    };
    let (status, channel) = ftp::connect(project, &hosts, socket, hosts[1]).unwrap();
    match (enabled, return_path) {
        (false, true) => {
            assert_eq!(status.transport.outcome, tcp::Outcome::Refused);
            assert!(channel.is_none());
            return;
        }
        (_, false) => {
            assert!(status.transport.trace.iter().any(|entry| matches!(
                entry.action,
                Action::Dropped {
                    reason: Drop::ReplyOffSubnet,
                    ..
                }
            )));
            assert!(status.reply.is_none() && channel.is_none());
            return;
        }
        (true, true) => {}
    }
    assert_eq!(status.reply, Some(Reply::Ready));
    let mut channel = channel.unwrap();
    let access = Access::Reader;
    for (command, expected) in [
        (
            Command::User(LabToken::parse(access.name()).unwrap()),
            Reply::NeedPass,
        ),
        (
            Command::Pass(LabToken::parse(access.lab_token()).unwrap()),
            Reply::Authorized,
        ),
        (Command::Binary, Reply::Binary),
    ] {
        assert_eq!(channel.command(command).unwrap().reply, Some(expected));
    }
    for (name, expected) in [
        ("readme.txt", lab::TEXT.as_bytes()),
        ("sample.bin", lab::BINARY),
    ] {
        assert_eq!(
            channel.command(Command::ExtendedPassive).unwrap().reply,
            Some(Reply::Passive(ftp::DATA_PORT))
        );
        let report = channel
            .transfer(DataOperation::Download(FileName::parse(name).unwrap()))
            .unwrap();
        assert_eq!(report.final_control.unwrap().reply, Some(Reply::Completed));
        assert!(matches!(report.outcome, TransferOutcome::Downloaded(bytes) if bytes == expected));
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (enabled, return_path, name) in [
        (true, true, "ftp-routed.cnl"),
        (false, true, "ftp-disabled.cnl"),
        (true, false, "ftp-no-return.cnl"),
    ] {
        let (project, pc, server) = lab::build(enabled, return_path);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        checks(&reopened, pc, server, enabled, return_path);
        assert_eq!(reopened, project);
        reopened.restore_startup(server).unwrap();
        checks(&reopened, pc, server, true, true);
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!("{} (restored: text and binary both match)", path.display());
    }
    Ok(())
}
