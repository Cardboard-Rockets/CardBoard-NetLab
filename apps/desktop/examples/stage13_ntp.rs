//! Generate cold, disposable CNL projects for human-style NTP testing.
#[path = "support/stage13_ntp_lab.rs"]
mod lab;

use netlab_packet_core::{
    Action, Drop, UdpBinding,
    ntp::{Query, query},
};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::ntp::Config;
use std::{fs, io::Cursor, num::NonZeroU16, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (enabled, return_path, filename) in [
        (true, true, "ntp-routed.cnl"),
        (false, true, "ntp-disabled.cnl"),
        (true, false, "ntp-no-return.cnl"),
    ] {
        let (project, hosts) = lab::build(enabled, return_path);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        let params = Query {
            client: UdpBinding {
                host: hosts[0].port,
                port: NonZeroU16::new(50_001).unwrap(),
            },
            server: hosts[1],
            start: Tick(0),
            client_offset_ms: 500,
        };
        let report = query(&reopened, &hosts, params)
            .map_err(|why| format!("measure original fixture: {why:?}"))?;
        match (enabled, return_path) {
            (false, _) => {
                assert!(report.sample.is_none());
                assert!(report.reply.is_none());
                assert!(report.request.trace.iter().any(|entry| matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::UdpPortUnbound,
                        ..
                    }
                )));
            }
            (true, false) => {
                assert!(report.sample.is_none());
                assert!(report.request.received.is_some());
                let reply = report.reply.as_ref().unwrap();
                assert!(reply.received.is_none());
                assert!(reply.trace.iter().any(|entry| matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::OffSubnet,
                        ..
                    }
                )));
            }
            (true, true) => assert!(report.sample.is_some()),
        }
        let server = hosts[1].port.node;
        assert_eq!(reopened.ntp_config(server, true), Config::new(true, -750));
        reopened.restore_startup(server).unwrap();
        let recovered = query(&reopened, &hosts, params)
            .map_err(|why| format!("measure after startup restore: {why:?}"))?;
        let outbound = recovered.request.received.unwrap().time.0;
        let returning = recovered.reply.unwrap().received.unwrap().time.0;
        let micros = (outbound + returning) * MICROS_PER_TICK;
        let sample = recovered.sample.unwrap();
        let delay = i128::from(micros) * (1_i128 << 32) / 1_000_000;
        assert!((i128::from(sample.delay_units) - delay).abs() <= 1);
        assert!((sample.offset_units + (5_i128 << 30)).abs() <= 1);
        let path = dir.join(filename);
        fs::write(&path, archive.get_ref())?;
        println!(
            "{} (restored: -1250.000 ms, round trip {micros} us)",
            path.display()
        );
    }
    Ok(())
}
