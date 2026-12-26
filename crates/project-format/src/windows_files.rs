//! Native Windows host-file boundary: no network namespaces, devices, streams
//! or reparse points. Only explicitly selected ordinary local files.
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf, Prefix},
};

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected ordinary local Windows file",
    )
}
fn reparse(metadata: &fs::Metadata) -> bool {
    metadata.file_attributes() & 0x400 != 0
}

fn validate_local_path(path: &Path, allow_missing: bool, directory: bool) -> io::Result<()> {
    let full = if path.is_absolute() {
        path.to_owned()
    } else {
        if matches!(
            path.components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        ) {
            return Err(denied());
        }
        std::env::current_dir()?.join(path)
    };
    let mut components = full.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(denied());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || !matches!(components.next(), Some(Component::RootDir))
    {
        return Err(denied());
    }
    let mut checked = PathBuf::from(prefix.as_os_str());
    checked.push(r"\");
    for component in components.by_ref() {
        let Component::Normal(name) = component else {
            return Err(denied());
        };
        let name_string = name.to_string_lossy();
        let stem = name_string
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        if name_string.ends_with(['.', ' '])
            || name_string.contains(':')
            || matches!(
                stem.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
            )
            || ["COM", "LPT"].iter().any(|prefix| {
                stem.strip_prefix(prefix).is_some_and(|n| {
                    matches!(
                        n,
                        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            })
        {
            return Err(denied());
        }
        checked.push(name);
        let final_part = checked == full;
        match fs::symlink_metadata(&checked) {
            Ok(metadata)
                if !reparse(&metadata)
                    && (if final_part && !directory {
                        metadata.is_file()
                    } else {
                        metadata.is_dir()
                    }) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && final_part && allow_missing => (),
            _ => return Err(denied()),
        }
    }
    if checked != full || checked.parent().is_none() {
        return Err(denied());
    }
    Ok(())
}

pub fn validate_windows_file(path: &Path, allow_missing: bool) -> io::Result<()> {
    validate_local_path(path, allow_missing, false)
}

pub fn validate_windows_directory(path: &Path) -> io::Result<()> {
    validate_local_path(path, false, true)
}

pub fn open_windows_file(path: &Path) -> io::Result<File> {
    validate_windows_file(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let metadata = file.metadata()?;
    if reparse(&metadata) || !metadata.is_file() {
        return Err(denied());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_devices_streams_and_network_namespaces() {
        for path in [
            r"\\server\share\file.cnl",
            r"\\.\PhysicalDrive0",
            r"C:\NUL",
            r"C:\x.txt:secret",
            r"C:relative",
            r"C:\..\file.cnl",
        ] {
            assert!(
                validate_windows_file(Path::new(path), true).is_err(),
                "{path}"
            );
        }
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("пример.cnl");
        assert!(validate_windows_file(&file, true).is_ok());
        fs::write(&file, b"test").unwrap();
        assert!(open_windows_file(&file).is_ok());
        assert!(open_windows_file(tmp.path()).is_err());
        assert!(validate_windows_directory(tmp.path()).is_ok());
        assert!(validate_windows_directory(&file).is_err());
        assert!(validate_windows_directory(Path::new(r"\\server\share")).is_err());
    }
}
