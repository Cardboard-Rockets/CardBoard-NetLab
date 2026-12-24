//! Generate disposable and validated EIGRP layouts for Mac QA.
#[path = "support/stage12_layout.rs"]
mod layout;

use netlab_packet_core::{TraceOutcome, eigrp::Session};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Endpoint, HostIpv4,
    eigrp::{Interface, Mode},
    routing::Network,
};
use std::{
    fs,
    io::{Cursor, Write},
    num::NonZeroU16,
    path::PathBuf,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let (mut project, a, b, [first, middle, last]) = layout::linear_routers();
    let next = |at| Endpoint { port: 1, ..at };
    let config = |asn: u16, mode| Interface {
        asn: asn.try_into().unwrap(),
        mode,
        bandwidth_kbps: 100_000.try_into().unwrap(),
        delay_tens_us: 10.try_into().unwrap(),
    };
    for (port, addr, mode) in [
        (first, "192.0.2.1", Mode::Passive),
        (next(first), "10.0.21.1", Mode::Active),
        (middle, "10.0.21.2", Mode::Active),
        (next(middle), "10.0.31.1", Mode::Active),
        (last, "10.0.31.2", Mode::Active),
        (next(last), "198.51.100.1", Mode::Passive),
    ] {
        project
            .set_running_interface_ipv4(port, HostIpv4::new(addr.parse()?, 24).ok())
            .unwrap();
        project
            .set_running_eigrp_interface(port, Some(config(7, mode)))
            .unwrap();
    }
    let left = "192.0.2.20".parse()?;
    let right = "198.51.100.20".parse()?;
    for (host, addr, gateway) in [(a, left, "192.0.2.1"), (b, right, "198.51.100.1")] {
        project
            .set_running_host_ipv4(host.node, HostIpv4::new(addr, 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(host.node, Some(gateway.parse()?))
            .unwrap();
    }
    let cases = [(a.node, right), (b.node, left)];
    let prefix = Network::containing(right, 24).unwrap();
    let tick = |seconds: u64| Tick(seconds * 1_000_000 / MICROS_PER_TICK);
    let echo = |session: &Session| {
        cases.map(|(src, dst)| session.echo_v4(src, dst).unwrap().rtt.is_some())
    };
    let check_relay = |session: &Session| {
        let route = session
            .routes(first.node)
            .into_iter()
            .find(|row| row.network == prefix)
            .unwrap();
        assert_eq!(
            (route.hops, route.vector.distance(), route.interface),
            (2, 33_280, next(first))
        );
        assert_eq!(echo(session), [true; 2]);
        for (src, dst) in cases {
            let trace = session
                .trace_v4(src, dst, NonZeroU16::new(4).unwrap())
                .unwrap();
            assert!(
                matches!(trace[3].outcome, TraceOutcome::Reached { address, .. } if address == dst)
            );
        }
    };
    let set_last_as = |project: &mut netlab_topology::Project, asn| {
        for port in [last, next(last)] {
            project.set_running_eigrp_interface(port, None).unwrap();
        }
        for (port, mode) in [(last, Mode::Active), (next(last), Mode::Passive)] {
            project
                .set_running_eigrp_interface(port, Some(config(asn, mode)))
                .unwrap();
        }
    };
    let mut fixtures = Vec::new();
    for split in [false, true] {
        let mut candidate = project.clone();
        if split {
            set_last_as(&mut candidate, 8);
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &candidate)
            .map_err(|error| format!("encode fixture: {error:?}"))?
            .into_inner();
        let mut reopened = netlab_project_format::read_from(Cursor::new(&bytes))
            .map_err(|error| format!("reopen fixture: {error:?}"))?
            .project;
        assert_eq!(candidate, reopened);
        let mut session = Session::new(&reopened).unwrap();
        assert_eq!(echo(&session), [false; 2]);
        session.advance(tick(1)).unwrap();
        assert_eq!(session.neighbors().count(), if split { 2 } else { 4 });
        assert!(session.routes(first.node).is_empty());
        session.advance(tick(6)).unwrap();
        assert_eq!(echo(&session), [false; 2]);
        assert_eq!(
            session
                .routes(middle.node)
                .iter()
                .any(|route| route.network == prefix),
            !split
        );
        session.advance(tick(11)).unwrap();
        if split {
            assert_eq!(echo(&session), [false; 2]);
            set_last_as(&mut reopened, 7);
            let mut repaired = Session::new(&reopened).unwrap();
            assert_eq!(echo(&repaired), [false; 2]);
            repaired.advance(tick(11)).unwrap();
            check_relay(&repaired);
        } else {
            check_relay(&session);
        }
        fixtures.push((
            if split {
                "eigrp-as-mismatch.cnl"
            } else {
                "eigrp-three-routers.cnl"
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
