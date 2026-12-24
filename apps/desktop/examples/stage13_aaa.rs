//! Generate cold AAA lab files and verify both routed exercises after reopen.
#[path = "support/stage13_aaa_lab.rs"]
mod lab;
use netlab_packet_core::{
    Action, Drop,
    aaa::{AdministrationTask, ExampleProof, Journal, Principal, Reason, Service},
    tcp,
};
use netlab_topology::{NodeId, Project, aaa::Config};
use std::{fs, io::Cursor, path::PathBuf};

const ON: Config = Config {
    network_enabled: true,
    administration_enabled: true,
};

fn check(project: &Project, [pc, server]: [NodeId; 2], enabled: bool, gateway: bool) {
    let mut journal = Journal::default();
    let network = journal
        .run_network(
            project,
            pc,
            server,
            Principal::LabStudent,
            ExampleProof::Matching,
        )
        .unwrap();
    let admin = journal
        .run_administration(
            project,
            pc,
            server,
            Principal::LabStudent,
            ExampleProof::Matching,
            AdministrationTask::EditSettings,
        )
        .unwrap();
    if !enabled {
        assert_eq!(admin.transport.outcome, tcp::Outcome::Refused);
        assert!(network.request.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
        assert!(network.reply.is_none());
    } else if !gateway {
        assert_eq!(
            admin.transport.outcome,
            tcp::Outcome::Failed(Drop::ReplyOffSubnet)
        );
        assert!(network.request.received.is_some());
        assert!(network.reply.as_ref().unwrap().received.is_none());
    } else {
        assert!(network.decision().unwrap().allows());
        assert_eq!(admin.decision().unwrap().reason, Reason::InsufficientRole);
        let edit = journal
            .run_administration(
                project,
                pc,
                server,
                Principal::LabOperator,
                ExampleProof::Matching,
                AdministrationTask::EditSettings,
            )
            .unwrap();
        assert!(edit.decision().unwrap().allows());
        assert_eq!(journal.totals(Service::NetworkAccess).allowed, 1);
        let totals = journal.totals(Service::DeviceAdministration);
        assert_eq!((totals.allowed, totals.denied), (1, 1));
        assert_eq!(journal.recent().len(), 3);
        return;
    }
    assert!(network.decision().is_none() && admin.decision().is_none());
    assert_eq!(journal.recent().len(), 0);
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    for (name, enabled, gateway) in [
        ("aaa-routed.cnl", true, true),
        ("aaa-disabled.cnl", false, true),
        ("aaa-no-return.cnl", true, false),
    ] {
        let (project, nodes) = lab::build(if enabled { ON } else { Config::default() }, gateway);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("write fixture: {why:?}"))?;
        let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        check(&reopened, nodes, enabled, gateway);
        assert_eq!(reopened, project);
        reopened.restore_startup(nodes[1]).unwrap();
        check(&reopened, nodes, true, true);
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!(
            "{} (cold reads and startup restoration verified)",
            path.display()
        );
    }
    Ok(())
}
