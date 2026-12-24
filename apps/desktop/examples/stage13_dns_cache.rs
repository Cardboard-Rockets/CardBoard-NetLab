//! Generate a cold CNL for the manual DNS cache workflow.
#[path = "support/stage13_dns_lab.rs"]
mod lab;

use netlab_packet_core::{
    DhcpSession, UdpBinding,
    dns::{self, AliasRecord, Name, Outcome},
};
use netlab_topology::{Endpoint, HostIpv4};
use std::{fs, io::Cursor, num::NonZeroU16, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let (mut project, mut hosts) = lab::build(true, true, true);
    let pc = hosts[0].port;
    let dns = hosts[1].port.node;
    let name = |s: &str| Name::parse(s).unwrap();
    let mut config = project.dns_config(dns, false).unwrap().clone();
    for (alias, target, ttl) in [
        ("portal.example", "inner.example", 10),
        ("inner.example", lab::DUAL_NAME, 3),
        ("zero.example", lab::DUAL_NAME, 0),
    ] {
        assert!(config.zone.put_alias(
            name(alias),
            AliasRecord {
                target: name(target),
                ttl
            }
        ));
    }
    project.set_running_dns_config(dns, Some(config)).unwrap();
    project.copy_running_to_startup(dns).unwrap();
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .map_err(|why| format!("write cold CNL: {why:?}"))?;
    let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
        .map_err(|why| format!("open cold CNL: {why:?}"))?
        .project;
    assert_eq!(reopened, project);
    assert!(reopened.host_ipv4(pc.node, false).is_none());
    let router = reopened
        .nodes()
        .map(|(node, _)| Endpoint { node, port: 0 })
        .find(|port| reopened.dhcp_pool(*port, false).is_some())
        .ok_or("DHCP pool missing")?;
    let mut session = DhcpSession::configured_snapshot(reopened.clone(), router)
        .map_err(|why| format!("configure DHCP: {why:?}"))?;
    let lease = session
        .acquire(pc, 42)
        .map_err(|why| format!("obtain DHCP lease: {why:?}"))?
        .address
        .ok_or("no DHCP ACK")?;
    let server = lease.dns.ok_or("no DNS from DHCP")?;
    assert_eq!(server, lab::DNS_ADDRESS);
    assert_eq!(lease.lease.address, hosts[0].address);
    assert_eq!(lease.prefix, hosts[0].prefix);
    assert!(lease.router.is_some());
    hosts[0].address = lease.lease.address;
    hosts[0].prefix = lease.prefix;
    // This snapshot alone gets the learned address and gateway. The file
    // deliberately stays cold, with no leases, resolved data, or caches.
    reopened
        .set_running_host_ipv4(
            pc.node,
            Some(HostIpv4::new(lease.lease.address, lease.prefix).unwrap()),
        )
        .unwrap();
    reopened
        .set_running_host_gateway(pc.node, lease.router)
        .unwrap();
    let binding = UdpBinding {
        host: pc,
        port: NonZeroU16::new(53000).unwrap(),
    };
    for (hostname, ttl) in [
        ("portal.example", 3),
        ("zero.example", 0),
        (lab::DUAL_NAME, 30),
    ] {
        let q = name(hostname);
        let a = dns::query_project(&reopened, &hosts, binding, server, &q, 43)
            .map_err(|why| format!("check A: {why:?}"))?;
        let aaaa = dns::query_ipv6_project(&reopened, &hosts, binding, server, &q, 44)
            .map_err(|why| format!("check AAAA: {why:?}"))?;
        assert!(a.query.received.is_some() && a.reply.unwrap().received.is_some());
        assert!(aaaa.query.received.is_some() && aaaa.reply.unwrap().received.is_some());
        assert!(matches!(a.outcome, Outcome::Address(record) if record.ttl == 30));
        assert!(
            matches!(aaaa.outcome, Outcome::Address(v6) if v6.len() == 2 && v6.iter().all(|r| r.ttl == 60))
        );
        assert_eq!(a.cache_ttl, Some(ttl));
        assert_eq!(
            aaaa.cache_ttl,
            Some(if hostname == lab::DUAL_NAME { 60 } else { ttl })
        );
    }
    fs::create_dir(&path)?;
    let file = path.join("dns-cache-dhcp.cnl");
    fs::write(&file, archive.get_ref())?;
    println!("{}", file.display());
    Ok(())
}
