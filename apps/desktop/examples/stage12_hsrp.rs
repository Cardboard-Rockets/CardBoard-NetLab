//! Generate a disposable HSRP topology and confirm it opens and fails over.
#[path = "support/stage12_hsrp_lab.rs"]
mod lab;

use netlab_packet_core::hsrp::{Role, Session};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::Endpoint;
use std::{fs, io::Cursor, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let (project, [a, b, _], [primary, backup]) = lab::build();
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .expect("encode HSRP fixture")
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&bytes))
        .expect("reopen HSRP fixture")
        .project;
    assert_eq!(project, reopened);
    let mut session = Session::new(&reopened).expect("start virtual HSRP");
    let ticks = |seconds| Tick(seconds * (1_000_000 / MICROS_PER_TICK));
    let cases = [(a, "198.51.100.20".parse()?), (b, "192.0.2.20".parse()?)];
    let echo = |session: &Session| {
        cases.map(|(src, dst)| session.echo_v4(src.node, dst).unwrap().rtt.is_some())
    };
    assert_eq!(echo(&session), [false; 2]);
    assert!(session.advance(ticks(5)).unwrap());
    assert_eq!(echo(&session), [true; 2]);
    for port in 0..=1 {
        session
            .set_port(Endpoint { port, ..primary }, false)
            .unwrap();
    }
    assert_eq!(echo(&session), [false; 2]);
    assert!(session.advance(ticks(15)).unwrap());
    assert_eq!(session.role(backup), Some(Role::Active));
    assert_eq!(echo(&session), [true; 2]);
    fs::create_dir(&dir)?;
    let path = dir.join("hsrp-redundant-gateways.cnl");
    fs::write(&path, bytes)?;
    println!("{}", path.display());
    Ok(())
}
