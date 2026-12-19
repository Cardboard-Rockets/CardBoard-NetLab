//! Strict native CNL drafts. Projects are parsed as data; archives are never extracted.
pub use netlab_topology::Project;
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
const VERSION: u32 = 2;
const HOST_IPV4: &str = "host-ipv4";
const SERIAL_CLOCK: &str = "serial-clock";
const COPPER_PORT: &str = "copper-port";
const COPPER_WIRING: &str = "copper-wiring";
const DEVICE_POWER: &str = "device-power";
const DEVICE_CLI: &str = "device-cli-config";
const DHCP_SETTINGS: &str = "dhcp-settings";
const DNS_SETTINGS: &str = "dns-settings";
const HTTP_SETTINGS: &str = "http-settings";
const IPV4_ROUTING: &str = "ipv4-routing";
const RIPV2_CONFIG: &str = "ripv2-config";
const ROUTER_DHCP: &str = "router-dhcp";
const SWITCH_VLAN: &str = "switch-vlan-config";
const IPV4_ACL: &str = "ipv4-acl";
const IPV4_INSPECTION: &str = "ipv4-inspection";
const MAX_ARCHIVE: u64 = 8 * 1024 * 1024;
const MAX_META: u64 = 4096;
const MAX_CONFIG: u64 = 2 * 1024 * 1024;
const MAX_TOPOLOGY: u64 = 4 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";
const TOPOLOGY: &str = "topology.json";
const CHECKSUMS: &str = "checksums.json";
const CONFIGS: &str = "configuration.json";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    configuration_sha256: Option<String>,
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn required_features(project: &Project) -> Vec<String> {
    [
        (project.has_host_ipv4(), HOST_IPV4),
        (project.has_serial_clock(), SERIAL_CLOCK),
        (project.has_copper_settings(), COPPER_PORT),
        (project.has_copper_wiring(), COPPER_WIRING),
        (project.has_power_overrides(), DEVICE_POWER),
        (project.has_device_cli_configuration(), DEVICE_CLI),
        (project.has_dhcp_settings(), DHCP_SETTINGS),
        (project.has_dns_settings(), DNS_SETTINGS),
        (project.has_router_dhcp_settings(), ROUTER_DHCP),
        (project.has_http_settings(), HTTP_SETTINGS),
        (project.has_routing_settings(), IPV4_ROUTING),
        (project.has_rip_settings(), RIPV2_CONFIG),
        (project.has_switch_vlan(), SWITCH_VLAN),
        (project.has_acl(), IPV4_ACL),
        (project.has_inspection(), IPV4_INSPECTION),
    ]
    .into_iter()
    .filter(|(present, _)| *present)
    .map(|(_, feature)| feature.into())
    .collect()
}

pub fn write_to<W: Write + Seek>(writer: W, project: &Project) -> Result<W, Error> {
    let manifest = serde_json::to_vec(&Manifest {
        format: FORMAT.into(),
        schema_version: VERSION,
        minimum_reader_version: VERSION,
        required_features: required_features(project),
    })?;
    let topology = serde_json::to_vec(&project.snapshot())?;
    let configs = serde_json::to_vec(&project.configuration_snapshot())?;
    if configs.len() as u64 > MAX_CONFIG {
        return Err(Error::Invalid("configuration too large"));
    }
    if topology.len() as u64 > MAX_TOPOLOGY {
        return Err(Error::Invalid("topology too large"));
    }
    let checksums = serde_json::to_vec(&Checksums {
        manifest_sha256: sha256(&manifest),
        topology_sha256: sha256(&topology),
        configuration_sha256: Some(sha256(&configs)),
    })?;
    let mut zip = ZipWriter::new(writer);
    for (name, data) in [
        (MANIFEST, manifest),
        (TOPOLOGY, topology),
        (CONFIGS, configs),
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

#[derive(Debug)]
pub struct Opened {
    pub project: Project,
    pub migrated: bool,
}

pub fn read_from<R: Read + Seek>(mut reader: R) -> Result<Opened, Error> {
    if reader.seek(std::io::SeekFrom::End(0))? > MAX_ARCHIVE {
        return Err(Error::Invalid("archive too large"));
    }
    reader.rewind()?;
    let mut zip = ZipArchive::new(reader)?;
    if !matches!(zip.len(), 3 | 4) {
        return Err(Error::Invalid("unexpected archive members"));
    }
    zip.validate_header_consistency()?;
    let (mut manifest, mut topology, mut checksums, mut configs) = (None, None, None, None);
    for index in 0..zip.len() {
        let mut file = zip.by_index(index)?;
        let (slot, limit) = match file.name_raw() {
            name if name == MANIFEST.as_bytes() => (&mut manifest, MAX_META),
            name if name == TOPOLOGY.as_bytes() => (&mut topology, MAX_TOPOLOGY),
            name if name == CHECKSUMS.as_bytes() => (&mut checksums, MAX_META),
            name if name == CONFIGS.as_bytes() => (&mut configs, MAX_CONFIG),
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
        || !matches!(manifest.schema_version, 1 | VERSION)
        || manifest.minimum_reader_version == 0
        || manifest.minimum_reader_version > manifest.schema_version
        || manifest.minimum_reader_version > VERSION
        || (manifest.schema_version == 1 && !manifest.required_features.is_empty())
        || manifest.required_features.iter().any(|feature| {
            !matches!(
                feature.as_str(),
                HOST_IPV4
                    | SERIAL_CLOCK
                    | COPPER_PORT
                    | COPPER_WIRING
                    | DEVICE_POWER
                    | DEVICE_CLI
                    | DHCP_SETTINGS
                    | DNS_SETTINGS
                    | ROUTER_DHCP
                    | HTTP_SETTINGS
                    | IPV4_ROUTING
                    | RIPV2_CONFIG
                    | SWITCH_VLAN
                    | IPV4_ACL
                    | IPV4_INSPECTION
            )
        })
    {
        return Err(Error::Unsupported);
    }
    let snapshot: TopologySnapshot = serde_json::from_slice(&topology)?;
    let migrated = manifest.schema_version == 1;
    let mut project = Project::from_topology(Topology::restore(snapshot).map_err(Error::Topology)?);
    match (migrated, configs, checksums.configuration_sha256) {
        (true, None, None) => {}
        (false, Some(configs), Some(checksum)) if sha256(&configs) == checksum => {
            project = project
                .with_configuration(serde_json::from_slice(&configs)?)
                .map_err(Error::Topology)?;
        }
        _ => return Err(Error::Invalid("configuration member or checksum mismatch")),
    }
    if required_features(&project) != manifest.required_features {
        return Err(Error::Invalid("configuration feature mismatch"));
    }
    Ok(Opened { project, migrated })
}

pub fn open(path: &Path) -> Result<Opened, Error> {
    if !path.metadata()?.is_file() {
        return Err(Error::Invalid("not a regular file"));
    }
    read_from(File::open(path)?)
}

/// Build and re-open the temporary ZIP before atomically replacing the destination.
pub fn save(path: &Path, project: &Project) -> Result<(), Error> {
    save_using(path, project, |temporary, path| {
        temporary
            .persist(path)
            .map_err(|error| error.error)
            .map(drop)
    })
}

fn save_using(
    path: &Path,
    project: &Project,
    replace: impl FnOnce(tempfile::NamedTempFile, &Path) -> std::io::Result<()>,
) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    write_to(temporary.as_file_mut(), project)?;
    temporary.as_file_mut().sync_all()?;
    if read_from(temporary.as_file_mut())?.project != *project {
        return Err(Error::Invalid("round-trip mismatch"));
    }
    replace(temporary, path)?;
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
    fn router_cli_fields_survive_cnl_and_keep_running_and_startup_separate() {
        use netlab_topology::HostIpv4;
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router".into(),
                position: Position { x: 20, y: 60 },
            })
            .unwrap()
        else {
            panic!("router missing")
        };
        let port = Endpoint {
            node: router,
            port: 0,
        };
        let console = Endpoint {
            node: router,
            port: 4,
        };
        let ipv4 = HostIpv4::new("10.2.4.1".parse().unwrap(), 24).unwrap();
        assert!(
            project
                .set_running_interface_ipv4(console, Some(ipv4))
                .is_err()
        );
        project
            .set_running_interface_ipv4(port, Some(ipv4))
            .unwrap();
        project
            .set_running_hostname(router, Some("Saved".into()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_hostname(router, Some("Live".into()))
            .unwrap();
        project.set_running_interface_ipv4(port, None).unwrap();
        assert_eq!(required_features(&project), vec![DEVICE_CLI]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.device_hostname(router, false), Some("Live"));
        assert_eq!(reopened.interface_ipv4(port, false), None);
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.device_hostname(router, false), Some("Saved"));
        assert_eq!(reopened.interface_ipv4(port, false), Some(ipv4));
    }

    #[test]
    fn inspection_persists_policy_and_bindings_without_runtime_state() {
        use netlab_topology::{
            acl::Direction,
            inspect::{Config, Protocols},
        };
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router")
        };
        let mut policy = Config::default();
        policy
            .set_policy(
                "traffic".into(),
                Protocols {
                    icmp: true,
                    tcp: true,
                },
            )
            .unwrap();
        policy.bind(0, Direction::In, Some("traffic")).unwrap();
        project
            .set_running_inspection(router, policy.clone())
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_inspection(router, Config::default())
            .unwrap();
        assert_eq!(required_features(&project), vec![IPV4_INSPECTION]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert!(reopened.inspection(router, false).is_none());
        assert_eq!(reopened.inspection(router, true), Some(&policy));
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.inspection(router, false), Some(&policy));
    }

    #[test]
    fn router_acl_persists_running_and_startup_without_affecting_other_devices() {
        use netlab_topology::acl::{Config, Direction, Kind, List};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router")
        };
        let mut saved = Config::default();
        saved
            .set_list("OUTSIDE_IN".into(), List::new(Kind::Extended))
            .unwrap();
        saved.assign(1, Direction::In, Some("OUTSIDE_IN")).unwrap();
        assert!(project.set_running_acl(pc.node, saved.clone()).is_err());
        assert!(project.set_running_acl(switch.node, saved.clone()).is_err());
        let mut invalid = saved.clone();
        invalid
            .assign(u16::MAX, Direction::Out, Some("OUTSIDE_IN"))
            .unwrap();
        assert!(project.set_running_acl(router, invalid).is_err());
        assert!(!project.has_acl());
        project.set_running_acl(router, saved.clone()).unwrap();
        project.copy_running_to_startup(router).unwrap();
        let mut running = saved.clone();
        running.assign(1, Direction::In, None).unwrap();
        project.set_running_acl(router, running.clone()).unwrap();
        assert_eq!(required_features(&project), vec![IPV4_ACL]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.acl(router, false), Some(&running));
        assert_eq!(reopened.acl(router, true), Some(&saved));
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.acl(router, false), Some(&saved));
        reopened.set_running_acl(router, Config::default()).unwrap();
        reopened.copy_running_to_startup(router).unwrap();
        assert!(required_features(&reopened).is_empty());
    }

    #[test]
    fn serialized_acl_rejects_missing_binding_and_invalid_standard_rule() {
        use netlab_topology::acl::Config;
        let nonexistent = serde_json::json!({
            "lists": {}, "interfaces": {"0": {"inbound": "MISSING"}}
        });
        assert!(serde_json::from_value::<Config>(nonexistent).is_err());
        let invalid = serde_json::json!({
            "lists": {"bad": {"kind":"Standard", "rules":[{
                "verdict":"Permit", "protocol":"Tcp",
                "source":{"address":"0.0.0.0", "wildcard":"255.255.255.255"},
                "destination":{"address":"0.0.0.0", "wildcard":"255.255.255.255"},
                "source_port":"Any", "destination_port":"Any"
            }]}}, "interfaces": {}
        });
        assert!(serde_json::from_value::<Config>(invalid).is_err());
    }

    #[test]
    fn switch_vlan_round_trip_separates_startup_and_rejects_non_switch_ports() {
        use netlab_topology::vlan::{Allowed, Id, Port, SwitchConfig};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let mut saved = SwitchConfig::default();
        let two = Id::new(2).unwrap();
        let three = Id::new(3).unwrap();
        saved.registry_mut().configure(two, "two".into()).unwrap();
        saved
            .registry_mut()
            .configure(three, "three".into())
            .unwrap();
        saved.set_port(0, Port::Access { id: two });
        saved.set_port(
            1,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::Only([two, three].into()),
            },
        );
        assert!(
            project
                .set_running_switch_vlan(pc.node, saved.clone())
                .is_err()
        );
        let mut invalid = saved.clone();
        invalid.set_port(8, Port::Access { id: two });
        assert!(
            project
                .set_running_switch_vlan(switch.node, invalid)
                .is_err()
        );
        assert!(!project.has_switch_vlan());
        project
            .set_running_switch_vlan(switch.node, saved.clone())
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        let mut running = saved.clone();
        running.registry_mut().remove(two).unwrap();
        project
            .set_running_switch_vlan(switch.node, running.clone())
            .unwrap();
        assert_eq!(required_features(&project), vec![SWITCH_VLAN]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.switch_vlan(switch.node, false), Some(&running));
        assert_eq!(reopened.switch_vlan(switch.node, true), Some(&saved));
        reopened.restore_startup(switch.node).unwrap();
        assert_eq!(reopened.switch_vlan(switch.node, false), Some(&saved));
        reopened
            .set_running_switch_vlan(switch.node, SwitchConfig::default())
            .unwrap();
        reopened.copy_running_to_startup(switch.node).unwrap();
        assert!(required_features(&reopened).is_empty());
    }

    #[test]
    fn malformed_vlan_settings_are_not_accepted_by_snapshot_restore() {
        let topology = fixture();
        let [pc, switch] = topology.links().next().unwrap().1.ends;
        for (port_owner, settings) in [
            (
                switch.node,
                serde_json::json!({"registry":{"2":"invalid name"}}),
            ),
            (
                switch.node,
                serde_json::json!({"ports":{"8":{"Access":{"id":2}}}}),
            ),
            (pc.node, serde_json::json!({"registry":{"2":"two"}})),
        ] {
            let input = serde_json::json!([[port_owner, {
                "startup": {"disabled_ports":[]},
                "running": {"disabled_ports":[], "switch_vlan":settings}
            }]]);
            let snapshot = serde_json::from_value(input).unwrap();
            assert!(
                Project::from_topology(topology.clone())
                    .with_configuration(snapshot)
                    .is_err()
            );
        }
    }

    #[test]
    fn power_round_trip_does_not_change_admin_or_startup_state() {
        let mut project = Project::from_topology(fixture());
        let port = project.links().next().unwrap().1.ends[0];
        project.set_running_port(port, false).unwrap();
        project.copy_running_to_startup(port.node).unwrap();
        project.set_running_port(port, true).unwrap();
        project.set_power(port.node, false).unwrap();
        assert_eq!(required_features(&project), vec![DEVICE_POWER]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.powered(port.node), Some(false));
        assert_eq!(reopened.enabled(port, false), Some(true));
        assert_eq!(reopened.enabled(port, true), Some(false));
        reopened.restore_startup(port.node).unwrap();
        assert_eq!(reopened.powered(port.node), Some(false));
        reopened.set_power(port.node, true).unwrap();
        assert_eq!(reopened.enabled(port, false), Some(false));
        assert!(required_features(&reopened).is_empty());
    }

    #[test]
    fn copper_wiring_declares_its_feature_and_preserves_fixed_ports() {
        use netlab_topology::{CopperSettings, CopperWiring, LinkState};
        let mut project = Project::from_topology(fixture());
        let (id, ends) = project
            .links()
            .next()
            .map(|(id, link)| (id, link.ends))
            .unwrap();
        assert!(required_features(&project).is_empty());
        for end in ends {
            project
                .set_running_copper(
                    end,
                    CopperSettings {
                        fixed_mdi: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            project.copy_running_to_startup(end.node).unwrap();
        }
        project
            .apply(Command::SetCopperWiring {
                link: id,
                wiring: CopperWiring::Crossover,
            })
            .unwrap();
        assert_eq!(
            required_features(&project),
            vec![COPPER_PORT, COPPER_WIRING]
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert!(ends.into_iter().all(|end| reopened.link_state(end)
            == Some(LinkState::WiringMismatch)
            && reopened.copper_settings(end, true).unwrap().fixed_mdi));
    }

    #[test]
    fn actual_file_round_trip_and_replace() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.cnl");
        save(&file, &Project::from_topology(fixture())).unwrap();
        assert_eq!(
            open(&file).unwrap().project,
            Project::from_topology(fixture())
        );
        save(&file, &Project::default()).unwrap();
        assert_eq!(open(&file).unwrap().project, Project::default());
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn failed_replacement_preserves_old_archive_and_cleans_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("preserve.cnl");
        let project = Project::from_topology(fixture());
        save(&path, &project).unwrap();
        let previous = std::fs::read(&path).unwrap();
        let result = save_using(&path, &Project::default(), |_, _| {
            Err(std::io::Error::other("simulated atomic replace failure"))
        });
        assert!(matches!(result, Err(Error::Io(_))));
        assert_eq!(std::fs::read(&path).unwrap(), previous);
        assert_eq!(open(&path).unwrap().project, project);
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn port_settings_round_trip_without_combining_running_and_startup() {
        let mut project = Project::from_topology(fixture());
        let pc = project.nodes().next().unwrap().0;
        let endpoint = Endpoint { node: pc, port: 0 };
        project.set_running_port(endpoint, false).unwrap();
        project.copy_running_to_startup(pc).unwrap();
        project.set_running_port(endpoint, true).unwrap();
        let data = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut opened = read_from(data).unwrap();
        assert!(!opened.migrated);
        assert_eq!(opened.project.enabled(endpoint, false), Some(true));
        assert_eq!(opened.project.enabled(endpoint, true), Some(false));
        opened.project.restore_startup(pc).unwrap();
        assert_eq!(opened.project.enabled(endpoint, false), Some(false));
        assert_eq!(opened.project.links().count(), 1);
    }

    #[test]
    fn host_addresses_survive_save_restore_and_startup_copy() {
        use netlab_topology::HostIpv4;
        let mut project = Project::from_topology(fixture());
        let host = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let first = HostIpv4::new("192.0.2.10".parse().unwrap(), 24).unwrap();
        let second = HostIpv4::new("198.51.100.10".parse().unwrap(), 27).unwrap();
        project.set_running_host_ipv4(host, Some(first)).unwrap();
        project.copy_running_to_startup(host).unwrap();
        project.set_running_host_ipv4(host, Some(second)).unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(archive).unwrap().project;
        assert_eq!(restored, project);
        assert_eq!(restored.host_ipv4(host, false), Some(second));
        assert_eq!(restored.host_ipv4(host, true), Some(first));
        restored.restore_startup(host).unwrap();
        assert_eq!(restored.host_ipv4(host, false), Some(first));
        assert!(HostIpv4::new("127.0.0.1".parse().unwrap(), 24).is_err());
        assert!(HostIpv4::new("192.0.2.1".parse().unwrap(), 33).is_err());
    }

    #[test]
    fn dhcp_settings_roundtrip_without_storing_a_lease() {
        use netlab_topology::{DhcpPool, HostIpv4};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("router missing");
        };
        let end = Endpoint {
            node: router,
            port: 0,
        };
        let ip = |last| std::net::Ipv4Addr::new(192, 168, 10, last);
        let saved = DhcpPool::new(
            ip(10),
            24,
            5,
            Some(ip(1)),
            Some(ip(2)),
            &[ip(11)..=ip(12), ip(14)..=ip(14)],
        )
        .unwrap();
        let live = DhcpPool::new(ip(20), 24, 7, None, None, &[]).unwrap();
        let manual = HostIpv4::new(ip(40), 24).unwrap();
        project.set_running_host_ipv4(client, Some(manual)).unwrap();
        project.copy_running_to_startup(client).unwrap();
        project.set_running_dhcp_client(client, true).unwrap();
        project
            .set_running_dhcp_pool(end, Some(saved.clone()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_dhcp_pool(end, Some(live.clone()))
            .unwrap();

        assert_eq!(required_features(&project), vec![HOST_IPV4, DHCP_SETTINGS]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(archive).unwrap().project;
        assert_eq!(restored, project);
        assert!(restored.dhcp_client(client, false));
        assert!(!restored.dhcp_client(client, true));
        assert_eq!(restored.host_ipv4(client, false), None);
        assert_eq!(restored.host_ipv4(client, true), Some(manual));
        assert_eq!(restored.dhcp_pool(end, true), Some(&saved));
        assert_eq!(restored.dhcp_pool(end, false), Some(&live));
        restored.restore_startup(router).unwrap();
        assert_eq!(restored.dhcp_pool(end, false), Some(&saved));
        restored
            .set_running_host_ipv4(client, Some(manual))
            .unwrap();
        assert!(!restored.dhcp_client(client, false));
    }

    #[test]
    fn router_dhcp_subnets_bind_to_exact_interfaces_after_reopen() {
        use netlab_topology::{HostIpv4, RouterDhcp, RouterSubnet};
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("router missing")
        };
        let end = Endpoint {
            node: router,
            port: 0,
        };
        let ip = |last| std::net::Ipv4Addr::new(10, 10, 0, last);
        let mut settings = RouterDhcp::default();
        settings.exclude(ip(1), ip(9)).unwrap();
        settings
            .set_pool(
                "Student",
                RouterSubnet {
                    network: ip(0),
                    prefix: 24,
                    gateway: Some(ip(1)),
                    dns: Some(ip(2)),
                },
            )
            .unwrap();
        project
            .set_running_router_dhcp(router, settings.clone())
            .unwrap();
        assert!(project.effective_dhcp_pool(end, false).is_none());
        project
            .set_running_interface_ipv4(end, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_router_dhcp(router, RouterDhcp::default())
            .unwrap();
        assert_eq!(required_features(&project), vec![DEVICE_CLI, ROUTER_DHCP]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(archive).unwrap().project;
        assert_eq!(restored, project);
        assert!(restored.effective_dhcp_pool(end, false).is_none());
        assert_eq!(restored.router_dhcp(router, true), Some(&settings));
        restored.restore_startup(router).unwrap();
        let effective = restored.effective_dhcp_pool(end, false).unwrap();
        assert_eq!(effective.offers().next(), Some(ip(10)));
        let legacy = netlab_topology::DhcpPool::new(ip(10), 24, 2, None, None, &[]).unwrap();
        let before = restored.clone();
        assert!(
            restored
                .set_running_dhcp_pool(end, Some(legacy.clone()))
                .is_err()
        );
        assert_eq!(restored, before);
        restored
            .set_running_router_dhcp(router, RouterDhcp::default())
            .unwrap();
        restored.set_running_dhcp_pool(end, Some(legacy)).unwrap();
        let before = restored.clone();
        assert!(restored.set_running_router_dhcp(router, settings).is_err());
        assert_eq!(restored, before);
    }

    #[test]
    fn rejects_overlapping_and_mixed_router_dhcp_storage() {
        use netlab_topology::{ConfigurationSnapshot, RouterDhcp};
        let subnet = |network, prefix| serde_json::json!({"network":network,"prefix":prefix,"gateway":null,"dns":null});
        let overlapping = serde_json::json!({
            "pools":[["lab",subnet("10.10.0.0",24)],["other",subnet("10.10.0.128",25)]], "exclusions":[]
        });
        assert!(serde_json::from_value::<RouterDhcp>(overlapping).is_err());
        let wrong_device = r#"[[1,{"running":{"disabled_ports":[],"router_dhcp":{"pools":[],"exclusions":[["10.10.0.1","10.10.0.9"]]}},"startup":{"disabled_ports":[]}}]]"#;
        let snapshot = serde_json::from_str::<ConfigurationSnapshot>(wrong_device).unwrap();
        assert!(
            Project::from_topology(fixture())
                .with_configuration(snapshot)
                .is_err()
        );
    }

    #[test]
    fn ipv4_routes_and_gateways_round_trip_without_leaking_to_other_profiles() {
        use netlab_topology::routing::{Network, Static, Table};
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("missing device");
            };
            id
        };
        let pc = add(Profile::Computer, "PC");
        let router = add(Profile::Router, "R");
        project
            .set_running_host_ipv4(
                pc,
                Some(netlab_topology::HostIpv4::new("10.0.0.2".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        let peer = "10.0.0.1".parse().unwrap();
        assert!(
            project
                .set_running_host_gateway(router, Some(peer))
                .is_err()
        );
        assert!(
            project
                .set_running_host_gateway(pc, Some("10.0.1.1".parse().unwrap()))
                .is_err()
        );
        project.set_running_host_gateway(pc, Some(peer)).unwrap();
        project.copy_running_to_startup(pc).unwrap();
        let mut table = Table::default();
        table
            .put(Static {
                destination: Network::new("0.0.0.0".parse().unwrap(), 0).unwrap(),
                next_hop: peer,
            })
            .unwrap();
        assert!(
            project
                .set_running_static_routes(pc, table.clone())
                .is_err()
        );
        project
            .set_running_static_routes(router, table.clone())
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_static_routes(router, Table::default())
            .unwrap();
        assert_eq!(required_features(&project), vec![HOST_IPV4, IPV4_ROUTING]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        restored.restore_startup(router).unwrap();
        assert_eq!(restored.static_routes(router, false), Some(&table));
        restored.set_running_dhcp_client(pc, true).unwrap();
        assert_eq!(restored.host_gateway(pc, false), None);
        restored.restore_startup(pc).unwrap();
        assert_eq!(restored.host_gateway(pc, false), Some(peer));
        let malformed =
            r#"[{"destination":{"address":"10.0.0.5","prefix":24},"next_hop":"10.0.0.1"}]"#;
        assert!(serde_json::from_str::<Table>(malformed).is_err());
        let duplicates = r#"[{"destination":{"address":"0.0.0.0","prefix":0},"next_hop":"10.0.0.1"},{"destination":{"address":"0.0.0.0","prefix":0},"next_hop":"10.0.0.3"}]"#;
        assert!(serde_json::from_str::<Table>(duplicates).is_err());
    }

    #[test]
    fn rip_configuration_is_bounded_and_round_trips_independently_of_running_state() {
        use netlab_topology::{rip::Config, routing::Network};
        let mut project = Project::from_topology(fixture());
        let pc = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "RIP Router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing RIP router");
        };
        let network = Network::new("10.0.0.0".parse().unwrap(), 8).unwrap();
        let config = Config::new(vec![network], vec![]).unwrap();
        assert!(config.matches("10.32.0.1".parse().unwrap()));
        assert!(!config.matches("192.0.2.1".parse().unwrap()));
        assert!(Config::new(vec![network, network], vec![]).is_none());
        assert!(Config::new(vec![], vec![0; 65]).is_none());
        assert!(
            project
                .set_running_rip_config(pc, Some(config.clone()))
                .is_err()
        );
        assert!(
            project
                .set_running_rip_config(router, Config::new(vec![], vec![u16::MAX]))
                .is_err()
        );
        project
            .set_running_rip_config(router, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project.set_running_rip_config(router, None).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == RIPV2_CONFIG)
        );
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        assert!(restored.rip_config(router, false).is_none());
        restored.restore_startup(router).unwrap();
        assert_eq!(restored.rip_config(router, false), Some(&config));
        assert!(
            serde_json::from_str::<Config>(r#"{"networks":[],"passive_ports":[1,1]}"#).is_err()
        );
    }

    #[test]
    fn virtual_http_files_round_trip_and_follow_running_startup_separation() {
        use netlab_topology::http::{Config, Path as WebPath};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        assert!(
            project
                .set_running_http_config(client, Some(Config::default()))
                .is_err()
        );
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Web".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let request = WebPath::parse("/").unwrap();
        let index = WebPath::parse("/index.html").unwrap();
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        config
            .files
            .put(index.clone(), "<h1>Original</h1>".into())
            .unwrap();
        project
            .set_running_http_config(server, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        config.enabled = false;
        config.files.put(index, "<h1>Edited</h1>".into()).unwrap();
        project
            .set_running_http_config(server, Some(config))
            .unwrap();
        assert_eq!(required_features(&project), vec![HTTP_SETTINGS]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        let running = restored.http_config(server, false).unwrap();
        assert!(!running.enabled);
        assert_eq!(running.files.get(&request), Some("<h1>Edited</h1>"));
        restored.restore_startup(server).unwrap();
        let running = restored.http_config(server, false).unwrap();
        assert!(running.enabled);
        assert_eq!(running.files.get(&request), Some("<h1>Original</h1>"));
        let wrong_profile = format!(
            r#"[[{},{{"running":{{"disabled_ports":[],"http":{{"enabled":true,"files":[]}}}},"startup":{{"disabled_ports":[]}}}}]]"#,
            client.get()
        );
        let snapshot =
            serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(&wrong_profile).unwrap();
        assert!(project.with_configuration(snapshot).is_err());
    }

    #[test]
    fn virtual_http_rejects_malformed_or_duplicate_archive_entries() {
        use netlab_topology::http::Config;
        for files in [
            serde_json::json!([["/../index.html", "a"]]),
            serde_json::json!([["/index.html", "x".repeat(1201)]]),
            serde_json::json!([["/index.html", "a"], ["/index.html", "b"]]),
        ] {
            assert!(
                serde_json::from_value::<Config>(serde_json::json!({"enabled":true,"files":files}))
                    .is_err()
            );
        }
    }

    #[test]
    fn dns_preserves_disabled_records_and_independent_startup_config() {
        use netlab_topology::{DnsConfig, DnsName, DnsRecord};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        assert!(
            project
                .set_running_dns_config(client, Some(DnsConfig::default()))
                .is_err()
        );
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Server".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let mut config = DnsConfig {
            enabled: true,
            ..Default::default()
        };
        let name = DnsName::parse("Lab.EXAMPLE.").unwrap();
        assert!(config.zone.put(
            name.clone(),
            DnsRecord {
                address: "192.0.2.42".parse().unwrap(),
                ttl: 60
            }
        ));
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        config.enabled = false;
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(required_features(&project), vec![DNS_SETTINGS]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        assert_eq!(restored.dns_config(server, false), Some(&config));
        assert!(restored.dns_config(server, true).unwrap().enabled);
        restored.restore_startup(server).unwrap();
        assert!(restored.dns_config(server, false).unwrap().enabled);
        assert!(
            restored
                .dns_config(server, false)
                .unwrap()
                .zone
                .get(&name)
                .is_some()
        );
    }

    #[test]
    fn dns_rejects_wrong_profiles_and_malformed_or_unbounded_zones() {
        let project = Project::from_topology(fixture());
        let wrong_profile = r#"[[1,{"running":{"disabled_ports":[],"dns":{"enabled":true,"zone":[]}},"startup":{"disabled_ports":[]}}]]"#;
        let snapshot =
            serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(wrong_profile).unwrap();
        assert!(project.with_configuration(snapshot).is_err());
        let entry =
            |name: &str, address: &str| serde_json::json!([name, {"address": address, "ttl":10}]);
        let check = |zone: serde_json::Value| {
            serde_json::from_value::<netlab_topology::DnsConfig>(
                serde_json::json!({"enabled":true,"zone":zone}),
            )
        };
        assert!(check(serde_json::json!([entry("a.test", "127.0.0.1")])).is_err());
        assert!(check(serde_json::json!([entry("bad..test", "192.0.2.1")])).is_err());
        assert!(
            check(serde_json::json!([
                entry("A.test.", "192.0.2.1"),
                entry("a.TEST", "192.0.2.2")
            ]))
            .is_err()
        );
        let mut records: Vec<_> = (0..256)
            .map(|i| entry(&format!("host-{i}.example"), "192.0.2.1"))
            .collect();
        assert!(check(serde_json::json!(records)).is_ok());
        records.push(entry("extra.example", "192.0.2.1"));
        assert!(check(serde_json::json!(records)).is_err());
    }

    #[test]
    fn dhcp_snapshot_rejects_bad_settings_and_wrong_profiles() {
        let project = Project::from_topology(fixture());
        let decode =
            |value: &str| serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(value);
        let conflicted = r#"[[1,{"running":{"disabled_ports":[],"dhcp_client":true,"host_ipv4":{"address":"192.168.10.2","prefix":24}},"startup":{"disabled_ports":[]}}]]"#;
        let wrong_client = r#"[[2,{"running":{"disabled_ports":[],"dhcp_client":true},"startup":{"disabled_ports":[]}}]]"#;
        for data in [conflicted, wrong_client] {
            assert!(
                project
                    .clone()
                    .with_configuration(decode(data).unwrap())
                    .is_err()
            );
        }
        let pool_on_pc = r#"[[1,{"running":{"disabled_ports":[],"dhcp_pools":{"0":{"start":"192.168.10.10","slots":3,"prefix":24,"gateway":null,"dns":null,"exclusions":[]}}},"startup":{"disabled_ports":[]}}]]"#;
        assert!(
            project
                .with_configuration(decode(pool_on_pc).unwrap())
                .is_err()
        );
        let overflowing = pool_on_pc.replace("\"slots\":3", "\"slots\":4097");
        assert!(decode(&overflowing).is_err());
    }

    #[test]
    fn serial_clock_roundtrips_with_ipv4_and_rejects_dte_settings() {
        use netlab_topology::{HostIpv4, LinkState, SerialRole};
        let mut project = Project::from_topology(fixture());
        let host = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        project
            .set_running_host_ipv4(
                host,
                Some(HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        let mut add = |name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Router,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected router")
            };
            Endpoint { node, port: 2 }
        };
        let a = add("R1");
        let b = add("R2");
        project
            .apply(Command::Connect {
                a: b,
                b: a,
                cable: None,
            })
            .unwrap();
        assert_eq!(project.serial_status(a).unwrap().role, SerialRole::Dce);
        assert!(project.set_running_clock(b, Some(64_000)).is_err());
        assert!(project.set_running_clock(a, Some(1)).is_err());
        project.set_running_clock(a, Some(64_000)).unwrap();
        project.copy_running_to_startup(a.node).unwrap();
        project.set_running_clock(a, Some(9_600)).unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.serial_status(b).unwrap().clock_bps, Some(9_600));
        reopened.restore_startup(a.node).unwrap();
        assert_eq!(reopened.serial_status(b).unwrap().clock_bps, Some(64_000));
        assert_eq!(reopened.link_state(b), Some(LinkState::Up));
    }

    #[test]
    fn ethernet_settings_roundtrip_with_separate_saved_state() {
        use netlab_topology::{CopperSettings, Duplex};
        let mut project = Project::from_topology(fixture());
        let host = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let port = Endpoint {
            node: host,
            port: 0,
        };
        let settings = CopperSettings {
            speed_mbps: 10,
            duplex: Duplex::Half,
            mtu: 576,
            fixed_mdi: false,
        };
        assert!(
            project
                .set_running_copper(
                    port,
                    CopperSettings {
                        speed_mbps: 1000,
                        ..settings
                    }
                )
                .is_err()
        );
        assert!(
            project
                .set_running_copper(
                    port,
                    CopperSettings {
                        mtu: 67,
                        ..settings
                    }
                )
                .is_err()
        );
        project.set_running_copper(port, settings).unwrap();
        project.copy_running_to_startup(host).unwrap();
        project
            .set_running_copper(port, CopperSettings::default())
            .unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(
            reopened.copper_settings(port, false),
            Some(CopperSettings::default())
        );
        reopened.restore_startup(host).unwrap();
        assert_eq!(reopened.copper_settings(port, false), Some(settings));
    }

    #[test]
    fn invalid_config_references_are_not_applied() {
        let project = Project::from_topology(fixture());
        for malformed in [
            r#"[[999,{"running":{"disabled_ports":[0]},"startup":{"disabled_ports":[]}}]]"#,
            r#"[[1,{"running":{"disabled_ports":[65535]},"startup":{"disabled_ports":[]}}]]"#,
            r#"[[1,{"running":{"disabled_ports":[1]},"startup":{"disabled_ports":[]}}]]"#,
            r#"[[1,{"running":{"disabled_ports":[0]},"startup":{"disabled_ports":[]}}],[1,{"running":{"disabled_ports":[0]},"startup":{"disabled_ports":[]}}]]"#,
        ] {
            let config = serde_json::from_str(malformed).unwrap();
            assert!(project.clone().with_configuration(config).is_err());
        }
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
                configuration_sha256: None,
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
        let legacy = read_from(archive(1, TOPOLOGY, true)).unwrap();
        assert!(legacy.migrated);
        assert_eq!(legacy.project, Project::from_topology(fixture()));
        assert!(matches!(
            read_from(archive(1, "../topology.json", true)),
            Err(Error::Invalid("unexpected archive path"))
        ));
        assert!(matches!(
            read_from(archive(1, TOPOLOGY, false)),
            Err(Error::Invalid("checksum mismatch"))
        ));
        assert!(matches!(
            read_from(archive(3, TOPOLOGY, true)),
            Err(Error::Unsupported)
        ));
    }
}
