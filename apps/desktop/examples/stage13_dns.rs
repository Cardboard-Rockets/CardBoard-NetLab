//! Generate isolated DNS projects approved by the virtual packet verifier.
#[path = "support/stage13_dns_lab.rs"]
mod lab;

use netlab_packet_core::{
    UdpBinding,
    dns::{self, Name, Outcome},
};
use std::{fs, io::Cursor, num::NonZeroU16, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (enabled, return_path, filename) in [
        (true, true, "dns-aaaa-routed.cnl"),
        (false, true, "dns-aaaa-disabled.cnl"),
        (true, false, "dns-aaaa-no-return.cnl"),
    ] {
        let (project, hosts) = lab::build(enabled, return_path, false);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write DNS fixture: {why:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen DNS fixture: {why:?}"))?
            .project;
        assert_eq!(project, reopened);
        let binding = UdpBinding {
            host: hosts[0].port,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let ask = |name| {
            dns::query_ipv6_project(
                &reopened,
                &hosts,
                binding,
                lab::DNS_ADDRESS,
                &Name::parse(name).unwrap(),
                1,
            )
            .map_err(|why| format!("verify DNS fixture: {why:?}"))
        };
        let reply = ask(lab::DUAL_NAME)?;
        assert_eq!(reply.query.received.is_some(), enabled);
        if enabled && return_path {
            let Outcome::Address(addresses) = reply.outcome else {
                return Err("missing DNS response".into());
            };
            let addresses: Vec<_> = addresses
                .iter()
                .map(|rr| (rr.address.to_string(), rr.ttl))
                .collect();
            assert_eq!(
                addresses,
                [
                    ("2001:db8::8".to_string(), 60),
                    ("2001:db8::9".to_string(), 60)
                ]
            );
            assert_eq!(ask(lab::A_ONLY)?.outcome, Outcome::NoData);
            assert_eq!(ask("absent.example")?.outcome, Outcome::NxDomain);
        } else {
            assert_eq!(reply.outcome, Outcome::Timeout);
            assert_eq!(reply.reply.is_some(), enabled);
            assert!(reply.reply.and_then(|report| report.received).is_none());
        }
        let path = dir.join(filename);
        fs::write(&path, archive.get_ref())?;
        println!("{}", path.display());
    }
    Ok(())
}
