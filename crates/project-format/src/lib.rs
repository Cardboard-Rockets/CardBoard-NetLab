//! Strict native CNL draft v1. Projects are parsed as data; archives are never extracted.
use netlab_topology::{Topology, TopologySnapshot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const FORMAT: &str = "CardBoard NetLab";
const VERSION: u32 = 1;
const MAX_ARCHIVE: u64 = 8 * 1024 * 1024;
const MAX_META: u64 = 4096;
const MAX_TOPOLOGY: u64 = 4 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";
const TOPOLOGY: &str = "topology.json";
const CHECKSUMS: &str = "checksums.json";

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Archive(zip::result::ZipError),
    Json(serde_json::Error),
    Topology(netlab_topology::Error),
    Invalid(&'static str),
    Unsupported,
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
impl From<zip::result::ZipError> for Error {
    fn from(error: zip::result::ZipError) -> Self {
        Self::Archive(error)
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    schema_version: u32,
    minimum_reader_version: u32,
    required_features: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checksums {
    manifest_sha256: String,
    topology_sha256: String,
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn write_to<W: Write + Seek>(writer: W, topology: &Topology) -> Result<W, Error> {
    let manifest = serde_json::to_vec(&Manifest {
        format: FORMAT.into(),
        schema_version: VERSION,
        minimum_reader_version: VERSION,
        required_features: vec![],
    })?;
    let topology = serde_json::to_vec(&topology.snapshot())?;
    if topology.len() as u64 > MAX_TOPOLOGY {
        return Err(Error::Invalid("topology too large"));
    }
    let checksums = serde_json::to_vec(&Checksums {
        manifest_sha256: sha256(&manifest),
        topology_sha256: sha256(&topology),
    })?;
    let mut zip = ZipWriter::new(writer);
    for (name, data) in [
        (MANIFEST, manifest),
        (TOPOLOGY, topology),
        (CHECKSUMS, checksums),
    ] {
        zip.start_file(
            name,
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )?;
        zip.write_all(&data)?;
    }
    Ok(zip.finish()?)
}

pub fn read_from<R: Read + Seek>(mut reader: R) -> Result<Topology, Error> {
    if reader.seek(std::io::SeekFrom::End(0))? > MAX_ARCHIVE {
        return Err(Error::Invalid("archive too large"));
    }
    reader.rewind()?;
    let mut zip = ZipArchive::new(reader)?;
    if zip.len() != 3 {
        return Err(Error::Invalid("unexpected archive members"));
    }
    zip.validate_header_consistency()?;
    let (mut manifest, mut topology, mut checksums) = (None, None, None);
    for index in 0..zip.len() {
        let mut file = zip.by_index(index)?;
        let (slot, limit) = match file.name_raw() {
            name if name == MANIFEST.as_bytes() => (&mut manifest, MAX_META),
            name if name == TOPOLOGY.as_bytes() => (&mut topology, MAX_TOPOLOGY),
            name if name == CHECKSUMS.as_bytes() => (&mut checksums, MAX_META),
            _ => return Err(Error::Invalid("unexpected archive path")),
        };
        if !file.is_file()
            || file.is_symlink()
            || file.compression() != CompressionMethod::Stored
            || file.size() > limit
            || file.compressed_size() != file.size()
            || slot.is_some()
        {
            return Err(Error::Invalid("invalid or duplicate archive member"));
        }
        let announced = file.size();
        let mut bytes = Vec::new();
        (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != announced {
            return Err(Error::Invalid("invalid member size"));
        }
        *slot = Some(bytes);
    }
    let (Some(manifest), Some(topology), Some(checksums)) = (manifest, topology, checksums) else {
        return Err(Error::Invalid("missing archive member"));
    };
    let checksums: Checksums = serde_json::from_slice(&checksums)?;
    if sha256(&manifest) != checksums.manifest_sha256
        || sha256(&topology) != checksums.topology_sha256
    {
        return Err(Error::Invalid("checksum mismatch"));
    }
    let manifest: Manifest = serde_json::from_slice(&manifest)?;
    if manifest.format != FORMAT
        || manifest.schema_version != VERSION
        || manifest.minimum_reader_version > VERSION
        || !manifest.required_features.is_empty()
    {
        return Err(Error::Unsupported);
    }
    let snapshot: TopologySnapshot = serde_json::from_slice(&topology)?;
    Topology::restore(snapshot).map_err(Error::Topology)
}

pub fn open(path: &Path) -> Result<Topology, Error> {
    if !path.metadata()?.is_file() {
        return Err(Error::Invalid("not a regular file"));
    }
    read_from(File::open(path)?)
}

/// Build and re-open the temporary ZIP before atomically replacing the destination.
pub fn save(path: &Path, topology: &Topology) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    write_to(temporary.as_file_mut(), topology)?;
    temporary.as_file_mut().sync_all()?;
    if read_from(temporary.as_file_mut())? != *topology {
        return Err(Error::Invalid("round-trip mismatch"));
    }
    temporary.persist(path).map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Endpoint, Position, Profile};
    use std::io::Cursor;

    fn fixture() -> Topology {
        let mut topology = Topology::default();
        let mut add = |profile, name: &str, x| match topology
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: -3 },
            })
            .unwrap()
        {
            Applied::NodeAdded(id) => id,
            _ => panic!("missing node"),
        };
        let pc = add(Profile::Computer, "ПК №1", 10);
        let switch = add(Profile::Switch, "Switch", 190);
        topology
            .apply(Command::Connect {
                a: Endpoint { node: pc, port: 0 },
                b: Endpoint {
                    node: switch,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        topology
    }

    #[test]
    fn actual_file_round_trip_and_replace() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.cnl");
        save(&file, &fixture()).unwrap();
        assert_eq!(open(&file).unwrap(), fixture());
        save(&file, &Topology::default()).unwrap();
        assert_eq!(open(&file).unwrap(), Topology::default());
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn rejects_wrong_members_checksums_and_future_schema() {
        fn archive(version: u32, name: &str, valid_checksum: bool) -> Cursor<Vec<u8>> {
            let manifest = serde_json::to_vec(&Manifest {
                format: FORMAT.into(),
                schema_version: version,
                minimum_reader_version: version,
                required_features: vec![],
            })
            .unwrap();
            let topology = serde_json::to_vec(&fixture().snapshot()).unwrap();
            let checksums = serde_json::to_vec(&Checksums {
                manifest_sha256: sha256(&manifest),
                topology_sha256: if valid_checksum {
                    sha256(&topology)
                } else {
                    "bad".into()
                },
            })
            .unwrap();
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, bytes) in [
                (MANIFEST, manifest),
                (name, topology),
                (CHECKSUMS, checksums),
            ] {
                writer
                    .start_file(
                        name,
                        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                    )
                    .unwrap();
                writer.write_all(&bytes).unwrap();
            }
            writer.finish().unwrap()
        }
        assert!(matches!(
            read_from(archive(1, "../topology.json", true)),
            Err(Error::Invalid("unexpected archive path"))
        ));
        assert!(matches!(
            read_from(archive(1, TOPOLOGY, false)),
            Err(Error::Invalid("checksum mismatch"))
        ));
        assert!(matches!(
            read_from(archive(2, TOPOLOGY, true)),
            Err(Error::Unsupported)
        ));
    }
}
