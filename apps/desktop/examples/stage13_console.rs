//! Produce cold CNL teaching examples; no live host reads or network.
#[path = "support/stage13_aaa_lab.rs"]
mod lab;
use netlab_packet_core::{
    Drop,
    aaa::{ExampleProof, Principal, Reason},
    remote_console::{Action, Lesson, Problem, Reply, Request, Sessions},
};
use netlab_simulation_core::Tick;
use netlab_topology::{Endpoint, NodeId, Project, aaa, remote_console};
use std::{fs, io::Cursor, path::PathBuf};

const ON: aaa::Config = aaa::Config {
    network_enabled: true,
    administration_enabled: true,
};
const SETTINGS: Option<remote_console::Config> =
    remote_console::Config::new(0, remote_console::Profile::EitherExercise, 5);
const NAMES: [(&str, bool, bool); 3] = [
    ("console-routed.cnl", true, true),
    ("console-no-return.cnl", true, false),
    ("console-aaa-off.cnl", false, true),
];

fn endpoint(node: NodeId) -> Endpoint {
    Endpoint { node, port: 0 }
}

fn check(project: &Project, [pc, server]: [NodeId; 2], enabled: bool, gateway: bool) {
    let mut sessions = Sessions::new(project.clone(), 1, Tick(0));
    let request = Request {
        origin: endpoint(pc),
        target: endpoint(server),
        lesson: Lesson::Ssh,
        principal: Principal::LabStudent,
        proof: ExampleProof::Matching,
    };
    if !enabled {
        assert_eq!(
            sessions.connect(request, sessions.time()),
            Err(Problem::Denied(Reason::ServiceOff))
        );
        return;
    }
    if !gateway {
        assert_eq!(
            sessions.connect(request, sessions.time()),
            Err(Problem::PathUnavailable(Drop::ReplyOffSubnet))
        );
        return;
    }
    assert_eq!(
        sessions.connect(
            Request {
                proof: ExampleProof::Incorrect,
                ..request
            },
            sessions.time()
        ),
        Err(Problem::Denied(Reason::IncorrectExampleProof)),
    );
    for lesson in [Lesson::Ssh, Lesson::Telnet] {
        let id = sessions
            .connect(Request { lesson, ..request }, sessions.time())
            .unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, id), Some(5));
        sessions.elapse_seconds(4).unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, id), Some(1));
        assert!(matches!(
            sessions.act(request.origin, id, Action::View, sessions.time()).unwrap(),
            Reply::Device { ipv4: Some(ip), .. } if ip.address().octets() == [198, 51, 100, 30]
        ));
        sessions.elapse_seconds(4).unwrap();
        assert_eq!(sessions.remaining_seconds(request.origin, id), Some(1));
        sessions.elapse_seconds(1).unwrap();
        assert_eq!(
            sessions.act(request.origin, id, Action::View, sessions.time()),
            Err(Problem::NoSuchSession)
        );
    }
}

fn archive(enabled: bool, gateway: bool) -> Vec<u8> {
    // Build with the good gateway, so startup restores the entire scenario.
    let (mut project, nodes) = lab::build(ON, true);
    let server = nodes[1];
    project
        .set_running_remote_console(server, SETTINGS)
        .unwrap();
    project.copy_running_to_startup(server).unwrap();
    project
        .set_running_aaa_config(
            server,
            Some(if enabled { ON } else { aaa::Config::default() }),
        )
        .unwrap();
    if !gateway {
        project.set_running_host_gateway(server, None).unwrap();
    }
    let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let mut fresh = netlab_project_format::read_from(Cursor::new(&data))
        .unwrap()
        .project;
    assert_eq!(fresh, project);
    assert_eq!(fresh.remote_console(server, false), SETTINGS);
    assert_eq!(fresh.remote_console(server, true), SETTINGS);
    check(&fresh, nodes, enabled, gateway);
    fresh.restore_startup(server).unwrap();
    check(&fresh, nodes, true, true);
    data
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (name, enabled, gateway) in NAMES {
        let data = archive(enabled, gateway);
        let path = dir.join(name);
        fs::write(&path, &data)?;
        println!(
            "{} ({} bytes, cold replay verified)",
            path.display(),
            data.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_reopens_all_three_labs_and_startup_repairs_them() {
        for (_, enabled, gateway) in NAMES {
            assert!(!archive(enabled, gateway).is_empty());
        }
    }
}
