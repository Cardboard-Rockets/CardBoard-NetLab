//! Explicit, single-file exchange for native dialogs. Never called by the simulator.
use super::{Error, FileName, MAX_FILE_BYTES, Problem, Role, Write};
use crate::{NodeId, Workspace};
use std::{
    io::{Read, Write as _},
    path::Path,
};

#[cfg(unix)]
fn open_host(path: &Path) -> Result<std::fs::File, Problem> {
    use rustix::fs::{Mode, OFlags, open};
    if !std::fs::symlink_metadata(path)
        .map_err(|_| Problem::HostRead)?
        .is_file()
    {
        return Err(Problem::HostRead);
    }
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Problem::HostRead)?;
    Ok(std::fs::File::from(descriptor))
}

#[cfg(windows)]
fn open_host(path: &Path) -> Result<std::fs::File, Problem> {
    netlab_project_format::open_windows_file(path).map_err(|_| Problem::HostRead)
}

fn read(path: &Path) -> Result<Vec<u8>, Problem> {
    let file = open_host(path)?;
    let metadata = file.metadata().map_err(|_| Problem::HostRead)?;
    if !metadata.is_file() {
        return Err(Problem::HostRead);
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(Error::FileTooLarge.into());
    }
    let mut data = Vec::new();
    file.take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| Problem::HostRead)?;
    if data.len() > MAX_FILE_BYTES {
        return Err(Error::FileTooLarge.into());
    }
    Ok(data)
}

fn save_new(path: &Path, bytes: &[u8]) -> Result<(), Problem> {
    #[cfg(windows)]
    netlab_project_format::validate_windows_file(path, true).map_err(|_| Problem::HostWrite)?;
    let parent = path.parent().ok_or(Problem::HostWrite)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|_| Problem::HostWrite)?;
    temporary.write_all(bytes).map_err(|_| Problem::HostWrite)?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| Problem::HostWrite)?;
    #[cfg(windows)]
    netlab_project_format::validate_windows_file(path, true).map_err(|_| Problem::HostWrite)?;
    temporary.persist_noclobber(path).map_err(|failure| {
        if failure.error.kind() == std::io::ErrorKind::AlreadyExists {
            Problem::HostExists
        } else {
            Problem::HostWrite
        }
    })?;
    Ok(())
}

pub(super) fn import(
    workspace: &mut Workspace,
    id: NodeId,
    role: Role,
    revision: u64,
    path: Option<&Path>,
) -> Result<Option<String>, Problem> {
    let Some(path) = path else {
        return Ok(None);
    };
    if role != Role::Editor {
        return Err(Error::Permission.into());
    }
    if workspace.revision != revision {
        return Err(Problem::Stale);
    }
    if !workspace.topology.supports_device_files(id) {
        return Err(Error::UnsupportedDevice.into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(FileName::parse)
        .ok_or(Problem::InvalidName)?;
    if workspace.topology.read_device_file(id, role, name).is_ok() {
        return Err(Error::AlreadyExists.into());
    }
    let bytes = read(path)?;
    let before = workspace.topology.clone();
    workspace
        .topology
        .write_device_file(id, role, name, Write::Create, bytes)?;
    workspace.record_history(before);
    Ok(Some(name.as_str().to_owned()))
}

pub(super) fn export(
    workspace: &Workspace,
    id: NodeId,
    role: Role,
    revision: u64,
    name: &str,
    path: Option<&Path>,
) -> Result<bool, Problem> {
    let Some(path) = path else {
        return Ok(false);
    };
    if workspace.revision != revision {
        return Err(Problem::Stale);
    }
    let name = FileName::parse(name).ok_or(Problem::InvalidName)?;
    let bytes = workspace.topology.read_device_file(id, role, name)?;
    save_new(path, bytes)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file as symlink;

    #[test]
    fn dialog_exchange_preserves_binary_and_does_not_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("sample.bin");
        let output = tmp.path().join("copy.bin");
        let bytes = [255, 0, 200, 13, 10];
        fs::write(&source, bytes).unwrap();
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Pc));
        let id = workspace.topology.nodes().next().unwrap().0;
        let initial = workspace.revision;
        assert_eq!(
            import(&mut workspace, id, Role::Reader, initial, Some(&source)),
            Err(Error::Permission.into())
        );
        assert_eq!(
            import(&mut workspace, id, Role::Editor, initial, None),
            Ok(None)
        );
        assert_eq!(
            import(&mut workspace, id, Role::Editor, initial, Some(&source)),
            Ok(Some("sample.bin".into()))
        );
        let rev = workspace.revision;
        assert_eq!(
            import(&mut workspace, id, Role::Editor, initial, Some(&source)),
            Err(Problem::Stale)
        );
        assert_eq!(
            import(&mut workspace, id, Role::Editor, rev, Some(&source)),
            Err(Error::AlreadyExists.into())
        );
        assert_eq!(
            export(
                &workspace,
                id,
                Role::Guest,
                rev,
                "sample.bin",
                Some(&output)
            ),
            Err(Error::Permission.into())
        );
        assert_eq!(
            export(&workspace, id, Role::Reader, rev, "sample.bin", None),
            Ok(false)
        );
        assert!(!output.exists());
        assert_eq!(
            export(
                &workspace,
                id,
                Role::Reader,
                rev,
                "sample.bin",
                Some(&output)
            ),
            Ok(true)
        );
        assert_eq!(fs::read(&output).unwrap(), bytes);
        fs::write(&output, b"keep").unwrap();
        assert_eq!(
            export(
                &workspace,
                id,
                Role::Reader,
                rev,
                "sample.bin",
                Some(&output)
            ),
            Err(Problem::HostExists)
        );
        assert_eq!(fs::read(&output).unwrap(), b"keep");
        assert_eq!(workspace.revision, rev);
        assert!(workspace.history(false));
        assert!(
            workspace
                .topology
                .read_device_file(id, Role::Reader, FileName::parse("sample.bin").unwrap())
                .is_err()
        );
    }

    #[test]
    fn import_refuses_indirection_directories_and_oversized_files_without_mutating() {
        let tmp = tempfile::tempdir().unwrap();
        let large = tmp.path().join("large.bin");
        let invalid = tmp.path().join("invalid name");
        let link = tmp.path().join("link.bin");
        let folder = tmp.path().join("folder");
        fs::write(&large, vec![255; MAX_FILE_BYTES + 1]).unwrap();
        fs::write(&invalid, b"example").unwrap();
        fs::create_dir(&folder).unwrap();
        let link_created = match symlink(&large, &link) {
            Ok(()) => true,
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(1314) => false,
            Err(e) => panic!("cannot create test symlink: {e}"),
        };
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Server));
        let id = workspace.topology.nodes().next().unwrap().0;
        let rev = workspace.revision;
        let before = workspace.topology.clone();
        let mut cases = vec![
            (large, Error::FileTooLarge.into()),
            (invalid, Problem::InvalidName),
            (folder, Problem::HostRead),
        ];
        if link_created {
            cases.push((link, Problem::HostRead));
        }
        for (path, error) in cases {
            assert_eq!(
                import(&mut workspace, id, Role::Editor, rev, Some(&path)),
                Err(error)
            );
            assert_eq!(workspace.revision, rev);
            assert_eq!(workspace.topology, before);
        }
    }
}
