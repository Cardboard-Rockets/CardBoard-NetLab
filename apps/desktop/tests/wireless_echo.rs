//! Offline radio addresses survive a cold CNL reopen; associations do not.
use netlab_packet_core::wireless::{Associations, EchoError, ExampleProof, Medium};
use netlab_topology::{
    Applied, Command, Position, Profile, Project,
    wireless::{Config, Ipv4, Lesson, NetworkName, Role},
};
use std::io::Cursor;

#[test]
fn cold_wireless_archive_requires_rejoin_before_echo_works() {
    let mut project = Project::default();
    let ap_ip = "192.0.2.1".parse().unwrap();
    let client_ip = "192.0.2.11".parse().unwrap();
    let mut add = |name, profile, role, address| {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: String::from(name),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        project
            .set_running_wireless(
                id,
                Some(Config {
                    role,
                    network: NetworkName::new("classroom").unwrap(),
                    lesson: Lesson::Wpa2,
                    passphrase: None,
                    ipv4: Some(Ipv4::new(address, 24).unwrap()),
                }),
            )
            .unwrap();
        project.copy_running_to_startup(id).unwrap();
        id
    };
    let ap = add("AP", Profile::Router, Role::AccessPoint, ap_ip);
    let pc = add("PC", Profile::Computer, Role::Client, client_ip);
    let mut connected = Associations::default();
    connected
        .join(&project, pc, ap, ExampleProof::Matching)
        .unwrap();
    let medium = Medium::new(&project, &connected);
    assert!(medium.echo(medium.interface(pc).unwrap(), ap_ip).is_ok());

    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let cold = netlab_project_format::read_from(Cursor::new(bytes))
        .unwrap()
        .project;
    assert_eq!(cold, project);
    assert_eq!(cold.links().count(), 0);
    assert!(cold.host_ipv4(pc, false).is_none());
    let mut restarted = Associations::default();
    let medium = Medium::new(&cold, &restarted);
    assert_eq!(
        medium.echo(medium.interface(pc).unwrap(), ap_ip),
        Err(EchoError::SourceDisconnected)
    );
    restarted
        .join(&cold, pc, ap, ExampleProof::Matching)
        .unwrap();
    let medium = Medium::new(&cold, &restarted);
    assert_eq!(
        medium
            .echo(medium.interface(pc).unwrap(), ap_ip)
            .unwrap()
            .responder
            .node(),
        ap
    );
    assert_eq!(
        medium
            .echo(medium.interface(ap).unwrap(), client_ip)
            .unwrap()
            .responder
            .node(),
        pc
    );
}
