//! TEST-SVC-03: preserve real virtual transfers across project round trips.
#[path = "../examples/support/stage13_tftp_lab.rs"]
mod lab;
use netlab_packet_core::tftp::{self, ErrorCode, Outcome};
use netlab_project_format::{read_from, write_to};
use netlab_topology::Project;
use std::io::Cursor;

fn reopen(project: &Project) -> Project {
    read_from(write_to(Cursor::new(Vec::new()), project).unwrap())
        .unwrap()
        .project
}

#[test]
fn routed_write_updates_only_running_and_survives_reopen_until_startup_restore() {
    let (project, hosts) = lab::build(true, true, true);
    let server = hosts[1].port;
    let request = lab::request(&hosts, "lab-01.bin");
    assert_eq!(
        tftp::download(&project, &hosts, lab::request(&hosts, lab::READ_ME))
            .unwrap()
            .outcome,
        Outcome::Received(lab::READ_ME_BODY.as_bytes().to_vec())
    );

    let original = project.clone();
    let mut project = reopen(&project);
    let bytes: Vec<_> = (0..513).map(|i| (i % 251) as u8).collect();
    let uploaded = tftp::upload(&mut project, &hosts, request, &bytes).unwrap();
    assert_eq!(uploaded.outcome, Outcome::Stored(513));
    assert_ne!(project, original);
    assert!(
        project
            .tftp_config(server.node, true)
            .unwrap()
            .files
            .get(request.name)
            .is_none()
    );
    let mut project = reopen(&project);
    assert_eq!(
        tftp::download(&project, &hosts, request).unwrap().outcome,
        Outcome::Received(bytes)
    );
    let before = project.clone();
    assert_eq!(
        tftp::upload(&mut project, &hosts, request, &[42])
            .unwrap()
            .outcome,
        Outcome::Denied(ErrorCode::AlreadyExists)
    );
    assert_eq!(project, before);
    project.restore_startup(server.node).unwrap();
    assert_eq!(project, original);
    assert_eq!(
        tftp::download(&project, &hosts, request).unwrap().outcome,
        Outcome::Denied(ErrorCode::NotFound)
    );
}
