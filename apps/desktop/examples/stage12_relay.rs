//! Generate and verify disposable DHCP relay fixtures for window testing.
#[path = "support/stage12_relay_lab.rs"]
mod lab;

use netlab_packet_core::DhcpSession;
use std::{fs, io::Cursor, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (client_route, relay_only, name) in [
        (true, false, "dhcp-relay.cnl"),
        (false, false, "dhcp-relay-no-return.cnl"),
        (false, true, "dhcp-relay-no-renew-ack.cnl"),
    ] {
        let (mut project, [a, b], [relay, server]) = lab::build(client_route);
        if relay_only {
            lab::return_only_to_relay(&mut project, server);
        }
        let returns = client_route || relay_only;
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|error| format!("encode fixture: {error:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|error| format!("reopen fixture: {error:?}"))?
            .project;
        assert_eq!(project, reopened);
        let mut service = DhcpSession::configured_relay(&reopened, relay, server)
            .expect("relayed DHCP configured");
        let first = service.acquire(a, 42).expect("virtual acquisition").address;
        let second = service.acquire(b, 43).expect("virtual acquisition").address;
        assert_eq!(
            first.map(|lease| (lease.lease.address, lease.router)),
            returns.then_some((lab::clients(20), Some(lab::clients(1))))
        );
        assert_eq!(
            second.map(|lease| lease.lease.address),
            returns.then_some(lab::clients(21))
        );
        if returns {
            let original = first.expect("initial lease");
            let renewed = service.renew(a, 44).expect("virtual renewal").address;
            if relay_only {
                assert_eq!(renewed, None);
                assert_eq!(service.address(a), Some(original));
            } else {
                let renewed = renewed.expect("acknowledged renewal");
                assert_eq!(renewed.lease.address, original.lease.address);
                assert!(renewed.lease.expires > original.lease.expires);
            }
            assert!(service.release(a, 45).expect("virtual release").released);
            assert!(service.address(a).is_none());
            assert_eq!(service.address(b), second);
        }
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!("{}", path.display());
    }
    let (mut project, [a, b], [relay, server]) = lab::build(true);
    lab::reserve_first_client(&mut project, a, server);
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .map_err(|why| format!("encode reservation fixture: {why:?}"))?;
    let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
        .map_err(|why| format!("reopen reservation fixture: {why:?}"))?
        .project;
    assert_eq!(reopened, project);
    let mut session = DhcpSession::configured_relay(&reopened, relay, server)
        .expect("reserved pool is available through the relay");
    for (client, transaction, address) in [(b, 50, 21), (a, 51, 20)] {
        let reply = session.acquire(client, transaction).unwrap();
        assert_eq!(reply.address.unwrap().lease.address, lab::clients(address));
    }
    let path = dir.join("dhcp-relay-reserved.cnl");
    fs::write(&path, archive.get_ref())?;
    println!("{}", path.display());
    Ok(())
}
