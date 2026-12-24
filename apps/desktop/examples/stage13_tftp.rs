//! Generate fresh, disposable CNL projects for a human-style TFTP check.
#[path = "support/stage13_tftp_lab.rs"]
mod lab;

use netlab_packet_core::{
    Drop,
    tftp::{self, ErrorCode, Outcome, Phase},
};
use std::{fs, io::Cursor, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (enabled, return_path, filename) in [
        (true, true, "tftp-routed.cnl"),
        (false, true, "tftp-disabled.cnl"),
        (true, false, "tftp-no-return.cnl"),
    ] {
        let (project, hosts) = lab::build(enabled, false, return_path);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        let read = tftp::download(&reopened, &hosts, lab::request(&hosts, lab::READ_ME))
            .map_err(|why| format!("read fixture: {why:?}"))?;
        let write = lab::request(&hosts, "upload.cfg");
        let body = b"virtual TFTP test\n";
        let denied = tftp::upload(&mut reopened, &hosts, write, body)
            .map_err(|why| format!("default write: {why:?}"))?;
        assert_eq!(project, reopened);
        match (enabled, return_path) {
            (false, _) => {
                assert_eq!(read.outcome, Outcome::TimedOut(Phase::Read));
                assert_eq!(read.flights[0].drop, Some(Drop::UdpPortUnbound));
                assert_eq!(denied.outcome, Outcome::TimedOut(Phase::Write));
            }
            (true, false) => {
                assert_eq!(read.outcome, Outcome::TimedOut(Phase::Data(1)));
                assert!(read.flights[0].received_after.is_some());
                assert_eq!(read.flights[1].drop, Some(Drop::OffSubnet));
                assert_eq!(denied.outcome, Outcome::TimedOut(Phase::Error));
            }
            (true, true) => {
                assert_eq!(
                    read.outcome,
                    Outcome::Received(lab::READ_ME_BODY.as_bytes().to_vec())
                );
                assert_eq!(denied.outcome, Outcome::Denied(ErrorCode::AccessDenied));
                let server = hosts[1].port.node;
                let mut config = reopened.tftp_config(server, false).unwrap().clone();
                config.allow_writes = true;
                reopened
                    .set_running_tftp_config(server, Some(config))
                    .unwrap();
                assert_eq!(
                    tftp::upload(&mut reopened, &hosts, write, body)
                        .unwrap()
                        .outcome,
                    Outcome::Stored(body.len())
                );
                let saved = netlab_project_format::write_to(Cursor::new(Vec::new()), &reopened)
                    .map_err(|why| format!("save written fixture: {why:?}"))?;
                let mut again = netlab_project_format::read_from(saved)
                    .map_err(|why| format!("reopen written fixture: {why:?}"))?
                    .project;
                assert_eq!(
                    tftp::download(&again, &hosts, write).unwrap().outcome,
                    Outcome::Received(body.to_vec())
                );
                again.restore_startup(server).unwrap();
                assert_eq!(again, project);
            }
        }
        let path = dir.join(filename);
        fs::write(&path, archive.get_ref())?;
        println!("{}", path.display());
    }
    Ok(())
}
