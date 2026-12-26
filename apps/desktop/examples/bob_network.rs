//! Reproduce the offline bob scenario in a fresh CNL; authentication and DHCP leases remain live state.
#[path = "support/bob_lab.rs"]
mod bob_lab;
use std::{fs::OpenOptions, path::PathBuf};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new .cnl destination")?,
    );
    let (project, _) = bob_lab::build();
    let output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    let archive = netlab_project_format::write_to(output, &project)
        .map_err(|why| format!("encode: {why:?}"))?;
    let reopened = netlab_project_format::read_from(archive)
        .map_err(|why| format!("read: {why:?}"))?
        .project;
    assert_eq!(project, reopened);
    println!(
        "{} | Virtual SSID: {} | Lab passphrase: {}",
        path.display(),
        bob_lab::SSID,
        bob_lab::PASSWORD
    );
    Ok(())
}
