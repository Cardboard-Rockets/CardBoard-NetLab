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
    let (mut project, devices) = bob_lab::build();
    let router = devices[0];
    let switch = devices[1];
    use netlab_device_cli::Session;
    for (device, is_router) in [(router, true), (switch, false)] {
        let mut session = Session::console(&project, device);
        let mut commands = vec![
            "enable",
            "configure terminal",
            "enable password lab-enable",
            "username labadmin privilege 15 password lab-user",
            "access-list 1 permit host 192.168.44.4",
        ];
        if is_router {
            commands.extend([
                "hostname R0",
                "access-list 1 deny any",
                "interface GigabitEthernet0/0/2",
                "shutdown",
                "exit",
                "line aux 0",
                "exit",
            ]);
        } else {
            commands.extend([
                "hostname Switch",
                "interface Vlan1",
                "description lan",
                "exit",
            ]);
        }
        commands.extend([
            "line con 0",
            "password lab-console",
            "login",
            "exit",
            "line vty 0 4",
            "access-class 1 in",
            "password lab-vty",
            "login",
            "exit",
        ]);
        if !is_router {
            commands.extend(["line vty 5 15", "login", "exit"]);
        }
        commands.extend(["end", "write memory"]);
        for command in commands {
            session
                .execute(&mut project, device, command)
                .map_err(|why| format!("fixture configuration command failed: {why:?}"))?;
        }
    }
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
        "{} | Virtual SSID: {} | Lab passphrase: {} | Console: lab-console | Telnet: lab-vty | Enable: lab-enable",
        path.display(),
        bob_lab::SSID,
        bob_lab::PASSWORD
    );
    Ok(())
}
