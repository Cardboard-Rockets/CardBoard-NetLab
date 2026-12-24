//! Generate validated, disposable dual-stack OSPF layouts for Mac QA.
#[path = "support/stage12_ripng.rs"]
mod setup;

use netlab_packet_core::{
    ipv6::{EchoPathMtus, HostObservations},
    ospf::Session,
};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Endpoint, HostIpv4,
    ospf::{Interface, Mode, Version},
};
use std::{
    fs,
    io::{Cursor, Write},
    num::{NonZeroU8, NonZeroU16},
    path::PathBuf,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let (mut topology, a, b, [first, middle, last]) = setup::laboratory();
    let next = |at| Endpoint { port: 1, ..at };
    for (port, addr, mode) in [
        (first, "192.0.2.1", Mode::Passive),
        (next(first), "10.0.21.1", Mode::Active),
        (middle, "10.0.21.2", Mode::Active),
        (next(middle), "10.0.31.1", Mode::Active),
        (last, "10.0.31.2", Mode::Active),
        (next(last), "198.51.100.1", Mode::Passive),
    ] {
        topology.set_running_ripng_mode(port, None).unwrap();
        topology
            .set_running_interface_ipv4(port, HostIpv4::new(addr.parse()?, 24).ok())
            .unwrap();
        for version in [Version::V2, Version::V3] {
            topology
                .set_running_ospf_interface(
                    port,
                    version,
                    Some(Interface {
                        mode,
                        area: 7,
                        cost: 10.try_into()?,
                    }),
                )
                .unwrap();
        }
    }
    let left = "192.0.2.20".parse()?;
    let right = "198.51.100.20".parse()?;
    for (host, addr, gateway) in [(a, left, "192.0.2.1"), (b, right, "198.51.100.1")] {
        topology
            .set_running_host_ipv4(host.node, HostIpv4::new(addr, 24).ok())
            .unwrap();
        topology
            .set_running_host_gateway(host.node, Some(gateway.parse()?))
            .unwrap();
    }
    let left_v6 = setup::LEFT.parse()?;
    let right_v6 = setup::RIGHT.parse()?;
    let acceptance = Tick(31_000_000 / MICROS_PER_TICK);
    let mut fixtures = Vec::new();
    for split in [false, true] {
        let mut candidate = topology.clone();
        if split {
            for version in [Version::V2, Version::V3] {
                candidate
                    .set_running_ospf_interface(
                        last,
                        version,
                        Some(Interface {
                            mode: Mode::Active,
                            area: 8,
                            cost: 10.try_into()?,
                        }),
                    )
                    .unwrap();
            }
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &candidate)
            .map_err(|error| format!("encode fixture: {error:?}"))?
            .into_inner();
        let reopened = netlab_project_format::read_from(Cursor::new(&bytes))
            .map_err(|error| format!("reopen fixture: {error:?}"))?
            .project;
        assert_eq!(candidate, reopened);
        let mut v2 = Session::new(&reopened, Version::V2).unwrap();
        let mut v3 = Session::new(&reopened, Version::V3).unwrap();
        assert!(v2.echo_v4(a.node, right).unwrap().rtt.is_none());
        assert!(v3.echo_v6(a, right_v6, 32).is_err());
        v2.advance(acceptance).unwrap();
        assert!(v3.echo_v6(a, right_v6, 32).is_err());
        v3.advance(acceptance).unwrap();
        for (src, dst, dst_v6) in [(a, right, right_v6), (b, left, left_v6)] {
            assert_eq!(v2.echo_v4(src.node, dst).unwrap().rtt.is_some(), !split);
            if !split {
                let trace = v2
                    .trace_v4(src.node, dst, NonZeroU16::new(8).unwrap(), None, None)
                    .unwrap();
                assert_eq!(trace.last().unwrap().ttl, 4);
            }
            let probe = |ttl| {
                v3.echo_v6_with_options(
                    src,
                    dst_v6,
                    1300,
                    NonZeroU8::new(ttl).unwrap(),
                    HostObservations {
                        now: Tick(0),
                        slaac: &[],
                        dhcp: &[],
                    },
                    Some(EchoPathMtus {
                        request: 1280,
                        reply: 1280,
                    }),
                )
            };
            assert_eq!(probe(64).is_ok(), !split);
            if !split {
                assert!(probe(3).is_err());
                assert!(probe(4).is_ok());
            }
        }
        let rid = |at: Endpoint| reopened.ospf_router_id(at.node).unwrap();
        for session in [&v2, &v3] {
            assert_eq!(
                session
                    .observed_database()
                    .records(rid(first), 7)
                    .any(|record| { record.origin == rid(last) && record.sender == rid(middle) }),
                !split
            );
            assert_eq!(session.now(), acceptance);
        }
        fixtures.push((
            if split {
                "ospf-area-mismatch.cnl"
            } else {
                "ospf-dual-stack.cnl"
            },
            bytes,
        ));
    }
    fs::create_dir(&dir)?;
    for (name, bytes) in fixtures {
        let path = dir.join(name);
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?
            .write_all(&bytes)?;
        println!("{}", path.display());
    }
    Ok(())
}
