//! Generate native QA fixtures only after checking their reopened virtual DNS.
#[path = "support/stage13_dns_lab.rs"]
mod lab;

use netlab_packet_core::{
    UdpBinding,
    dns::{
        self, AliasRecord, CnameOutcome, ExtraAnswer, ExtraData, ExtraKind, ExtraOutcome, Name,
        Outcome,
    },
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
        (true, true, "dns-records-routed.cnl"),
        (false, true, "dns-records-disabled.cnl"),
        (true, false, "dns-records-no-return.cnl"),
    ] {
        let (mut project, hosts) = lab::build(enabled, return_path, false);
        let id = hosts[1].port.node;
        let name = |s: &str| Name::parse(s).unwrap();
        let host = name(lab::DUAL_NAME);
        let alias = name("portal.example");
        let alias_record = AliasRecord {
            target: host.clone(),
            ttl: 30,
        };
        let reverse = name("30.100.51.198.in-addr.arpa");
        let large = name("large.example");
        let mut config = project.dns_config(id, false).unwrap().clone();
        assert!(config.zone.put_alias(alias.clone(), alias_record.clone()));
        let records = [
            (
                host.clone(),
                ExtraData::Mx {
                    preference: 10,
                    exchange: name("mx1.example"),
                },
                45,
            ),
            (
                host.clone(),
                ExtraData::Mx {
                    preference: 20,
                    exchange: name("mx2.example"),
                },
                45,
            ),
            (host.clone(), ExtraData::Ns(name("names.example")), 36),
            (reverse.clone(), ExtraData::Ptr(name("names.example")), 90),
            (host, ExtraData::Txt("  учебная зона  ".into()), 25),
        ];
        for (owner, data, ttl) in &records {
            assert!(config.zone.insert_extra(owner.clone(), data.clone(), *ttl));
        }
        for content in ["a".repeat(255), "b".repeat(255)] {
            assert!(
                config
                    .zone
                    .insert_extra(large.clone(), ExtraData::Txt(content), 25)
            );
        }
        project.set_running_dns_config(id, Some(config)).unwrap();
        project.copy_running_to_startup(id).unwrap();

        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write DNS fixture: {why:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(bytes.get_ref()))
            .map_err(|why| format!("reopen DNS fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        let binding = UdpBinding {
            host: hosts[0].port,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let cname =
            dns::query_cname_project(&reopened, &hosts, binding, lab::DNS_ADDRESS, &alias, 1)
                .map_err(|why| format!("verify alias: {why:?}"))?;
        assert_eq!(cname.query.received.is_some(), enabled);
        assert_eq!(cname.reply.is_some(), enabled);
        let works = enabled && return_path;
        assert_eq!(
            cname.reply.and_then(|report| report.received).is_some(),
            works
        );
        assert_eq!(
            cname.outcome,
            if works {
                CnameOutcome::Alias(alias_record)
            } else {
                CnameOutcome::Timeout
            }
        );
        let extra = |owner, kind| {
            dns::query_extra_project(&reopened, &hosts, binding, lab::DNS_ADDRESS, owner, 2, kind)
                .map_err(|why| format!("verify DNS records: {why:?}"))
        };
        for (owner, kind) in [
            (&records[0].0, ExtraKind::Mx),
            (&records[0].0, ExtraKind::Ns),
            (&reverse, ExtraKind::Ptr),
            (&records[0].0, ExtraKind::Txt),
        ] {
            let got = extra(owner, kind)?;
            assert_eq!(got.query.received.is_some(), enabled);
            assert_eq!(
                got.reply.and_then(|report| report.received).is_some(),
                works
            );
            let want = if works {
                ExtraOutcome::Records(
                    records
                        .iter()
                        .filter(|(candidate, data, _)| candidate == owner && data.kind() == kind)
                        .map(|(_, data, ttl)| ExtraAnswer {
                            data: data.clone(),
                            ttl: *ttl,
                        })
                        .collect(),
                )
            } else {
                ExtraOutcome::Timeout
            };
            assert_eq!(got.outcome, want);
        }
        if works {
            assert_eq!(
                extra(&large, ExtraKind::Txt)?.outcome,
                ExtraOutcome::Truncated
            );
            assert_eq!(extra(&alias, ExtraKind::Mx)?.outcome, ExtraOutcome::NoData);
            assert_eq!(
                extra(&name("absent.example"), ExtraKind::Mx)?.outcome,
                ExtraOutcome::NxDomain
            );
            assert!(matches!(dns::query_ipv6_project(&reopened, &hosts, binding,
                lab::DNS_ADDRESS, &alias, 3).map_err(|why| format!("verify alias address: {why:?}"))?.outcome,
                Outcome::Address(addresses) if addresses.len() == 2));
        }
        let path = dir.join(filename);
        fs::write(&path, bytes.get_ref())?;
        println!("{}", path.display());
    }
    Ok(())
}
