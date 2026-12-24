//! Generate a disposable cold file manager project and known local sample bytes.
use netlab_topology::{
    Applied, Command, NodeId, Position, Profile, Project,
    vfs::{Error, FileName, Role, Write},
};
use std::{fs, io::Cursor, path::PathBuf};

const PC: &str = "Редактор компьютера\n";
const SERVER: &str = "Заметки сервера\n";
const BINARY: &[u8] = &[0, 255, 8, 128, 13, 10, 42];
const IMPORT: &[u8] = &[192, 0, 2, 1, 255, 0];

fn add(project: &mut Project, profile: Profile, name: &str, x: i32) -> NodeId {
    let Applied::NodeAdded(id) = project
        .apply(Command::Add {
            profile,
            name: name.into(),
            position: Position { x, y: 100 },
        })
        .unwrap()
    else {
        unreachable!()
    };
    id
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    let mut project = Project::default();
    let pc = add(&mut project, Profile::Computer, "Workstation", 95);
    let server = add(&mut project, Profile::Server, "Служба файлов", 270);
    let notes = FileName::parse("notes.txt").unwrap();
    let sample = FileName::parse("sample.bin").unwrap();
    for (id, name, bytes) in [
        (pc, notes, PC.as_bytes()),
        (server, notes, SERVER.as_bytes()),
        (server, sample, BINARY),
    ] {
        project
            .write_device_file(id, Role::Editor, name, Write::Create, bytes.to_vec())
            .unwrap();
    }
    project.copy_running_to_startup(server).unwrap();
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .map_err(|why| format!("write fixture: {why:?}"))?;
    let mut reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
        .map_err(|why| format!("reopen fixture: {why:?}"))?
        .project;
    assert_eq!(reopened, project);
    reopened.restore_startup(server).unwrap();
    assert_eq!(
        reopened.read_device_file(pc, Role::Reader, notes).unwrap(),
        PC.as_bytes()
    );
    assert_eq!(
        reopened
            .read_device_file(server, Role::Reader, notes)
            .unwrap(),
        SERVER.as_bytes()
    );
    assert_eq!(
        reopened
            .read_device_file(server, Role::Reader, sample)
            .unwrap(),
        BINARY
    );
    assert_eq!(
        reopened.read_device_file(pc, Role::Reader, sample),
        Err(Error::NotFound)
    );
    assert_eq!(
        reopened.device_files(server, Role::Guest).err(),
        Some(Error::Permission)
    );
    assert!(
        reopened.ftp_config(server, false).is_none()
            && reopened.tftp_config(server, false).is_none()
    );
    fs::write(dir.join("device-files.cnl"), archive.get_ref())?;
    fs::write(dir.join("import-sample.bin"), IMPORT)?;
    fs::write(dir.join("expected-server-sample.bin"), BINARY)?;
    fs::write(dir.join("oversize.bin"), [0; 4097])?;
    println!(
        "{} (cold files, isolation and startup restoration verified)",
        dir.display()
    );
    Ok(())
}
