//! Generate cold routed mail fixtures and assert readback and startup recovery.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    mail::{Alias, Config},
};

const FROM: &str = "a@mail.example";
const TO: &str = "b@mail.example";
const BODY: &str = "NetLab mail check\n.Second line";

fn build(smtp: bool, pop3: bool, return_path: bool) -> (Project, [NodeId; 3]) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 180 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let pc = add(Profile::Computer, "Workstation", 145);
    let router = add(Profile::Router, "Transit", 390);
    let server = add(Profile::Server, "Post Office", 635);
    let reader = add(Profile::Computer, "Reader", 885);
    let switch = add(Profile::Switch, "Mail LAN", 520);
    let server_lan = Endpoint { port: 1, ..router };
    for (a, b) in [
        (pc, router),
        (server_lan, switch),
        (server, Endpoint { port: 1, ..switch }),
        (reader, Endpoint { port: 2, ..switch }),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (port, addr) in [(router, [192, 0, 2, 1]), (server_lan, [198, 51, 100, 1])] {
        project
            .set_running_interface_ipv4(port, HostIpv4::new(addr.into(), 24).ok())
            .unwrap();
    }
    for (host, address, gateway) in [
        (pc, [192, 0, 2, 20], [192, 0, 2, 1]),
        (server, [198, 51, 100, 30], [198, 51, 100, 1]),
        (reader, [198, 51, 100, 40], [198, 51, 100, 1]),
    ] {
        project
            .set_running_host_ipv4(host.node, HostIpv4::new(address.into(), 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(host.node, Some(gateway.into()))
            .unwrap();
    }
    project
        .set_running_mail_config(server.node, Config::new(true, true, [FROM, TO]))
        .unwrap();
    project.copy_running_to_startup(server.node).unwrap();
    project
        .set_running_mail_config(server.node, Config::new(smtp, pop3, [FROM, TO]))
        .unwrap();
    if !return_path {
        project.set_running_host_gateway(server.node, None).unwrap();
    }
    (project, [pc.node, reader.node, server.node])
}

use netlab_packet_core::{
    Drop,
    mail_lab::{Action, Output, Problem, Runtime},
    smtp::Body,
};
use std::{fs, io::Cursor, num::NonZeroU8, path::PathBuf};

fn check(
    project: &Project,
    [sender, reader, server]: [NodeId; 3],
    smtp: bool,
    pop3: bool,
    return_path: bool,
) {
    let mut runtime = Runtime::default();
    let mut apply = |pc, account, action| {
        let job = runtime.start(project, 0, pc, server, Alias::parse(account).unwrap())?;
        runtime.finish(project, 0, job.run(action)?)
    };
    let sent = apply(
        sender,
        FROM,
        Action::Send {
            recipient: TO.into(),
            body: Body::parse(BODY).unwrap(),
        },
    );
    let list = apply(reader, TO, Action::List);
    if !return_path {
        assert_eq!(sent, Err(Problem::Network(Drop::ReplyOffSubnet)));
        assert_eq!(list, Ok(Output::Inbox(vec![])));
        return;
    }
    assert_eq!(
        sent,
        if smtp {
            Ok(Output::Sent)
        } else {
            Err(Problem::NoListener)
        }
    );
    if !pop3 {
        assert_eq!(list, Err(Problem::NoListener));
    } else if !smtp {
        assert_eq!(list, Ok(Output::Inbox(vec![])));
    } else {
        assert!(matches!(list, Ok(Output::Inbox(ref items)) if items.len() == 1));
        let Output::Message(message) = apply(reader, TO, Action::Read(NonZeroU8::MIN)).unwrap()
        else {
            panic!("missing message");
        };
        assert_eq!(message.sender(), FROM);
        assert_eq!(message.body().as_str(), BODY);
    }
    if pop3 {
        let mut cold = Runtime::default();
        let list = cold
            .start(project, 0, reader, server, Alias::parse(TO).unwrap())
            .unwrap()
            .run(Action::List)
            .unwrap();
        assert_eq!(cold.finish(project, 0, list), Ok(Output::Inbox(vec![])));
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (smtp, pop3, return_path, name) in [
        (true, true, true, "mail-routed.cnl"),
        (false, true, true, "mail-no-smtp.cnl"),
        (true, false, true, "mail-no-pop3.cnl"),
        (true, true, false, "mail-no-return.cnl"),
    ] {
        let (project, nodes) = build(smtp, pop3, return_path);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        check(&reopened, nodes, smtp, pop3, return_path);
        reopened.restore_startup(nodes[2]).unwrap();
        check(&reopened, nodes, true, true, true);
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!(
            "{} (restored: mail received, new inbox empty)",
            path.display()
        );
    }
    Ok(())
}
