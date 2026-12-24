//! Generate a disposable, validated native QA layout for virtual RIPng.
#[path = "support/stage12_ripng.rs"]
mod setup;

use netlab_packet_core::ipv6::RipngSession;
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use std::{
    fs,
    io::{Cursor, Write},
    path::PathBuf,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let (project, a, b, routers) = setup::laboratory();
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .map_err(|error| format!("encode fixture: {error:?}"))?
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&bytes))
        .map_err(|error| format!("reopen fixture: {error:?}"))?
        .project;
    assert_eq!(project, reopened);
    let mut ripng = RipngSession::new(&reopened).unwrap();
    assert!(ripng.echo(a, setup::RIGHT.parse()?, 32).is_err());
    ripng.advance(Tick(31_000_000 / MICROS_PER_TICK)).unwrap();
    for (from, dst) in [(a, setup::RIGHT), (b, setup::LEFT)] {
        assert!(ripng.echo(from, dst.parse()?, 32).is_ok());
    }
    assert!(
        ripng
            .routes(routers[0].node)
            .any(|row| row.network.contains(setup::RIGHT.parse().unwrap()))
    );
    fs::create_dir(&dir)?;
    let path = dir.join("ripng-three-routers.cnl");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?
        .write_all(&bytes)?;
    println!("{}", path.display());
    Ok(())
}
