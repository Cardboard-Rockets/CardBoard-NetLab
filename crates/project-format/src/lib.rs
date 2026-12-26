//! Strict native CNL drafts. Projects are parsed as data; archives are never extracted.
pub use netlab_topology::Project;
pub mod native_pkt;
pub mod packet_tracer;
use netlab_topology::{Topology, TopologySnapshot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, Write},
    path::Path,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const FORMAT: &str = "CardBoard NetLab";
const VERSION: u32 = 2;
const HOST_IPV4: &str = "host-ipv4";
const HOST_DNS: &str = "host-dns";
const SERIAL_CLOCK: &str = "serial-clock";
const COPPER_PORT: &str = "copper-port";
const COPPER_WIRING: &str = "copper-wiring";
const DEVICE_POWER: &str = "device-power";
const DEVICE_CLI: &str = "device-cli-config";
const DHCP_SETTINGS: &str = "dhcp-settings";
const DHCP_OPTION_150: &str = "dhcp-option-150";
const DHCP_RESERVATIONS: &str = "dhcp-reservations";
const DNS_SETTINGS: &str = "dns-settings";
const DNS_AAAA: &str = "dns-aaaa";
const DNS_CNAME: &str = "dns-cname";
const DNS_EXTRA: &str = "dns-extra-records";
const HTTP_SETTINGS: &str = "http-settings";
const HTTP_ASSETS: &str = "http-binary-assets";
const FTP_SETTINGS: &str = "ftp-settings";
const DEVICE_FILES: &str = "device-files";
const TFTP_SETTINGS: &str = "tftp-settings";
const AAA_SETTINGS: &str = "aaa-settings";
const VIRTUAL_VOICE: &str = "virtual-voice-policy";
const IP_PHONE_MODEL: &str = "ip-phone-model";
const PHONE_POE: &str = "virtual-phone-poe";
const VIRTUAL_CONSOLE: &str = "virtual-console-policy";
const DEVICE_MANAGEMENT: &str = "device-management-policy";
const DEVICE_MANAGEMENT_LINES: &str = "device-management-lines";
const DEVICE_DESCRIPTIONS: &str = "device-interface-descriptions";
const VIRTUAL_WIRELESS: &str = "virtual-wireless-policy";
const VIRTUAL_WIRELESS_IPV4: &str = "virtual-wireless-ipv4";
const SNMP_SETTINGS: &str = "snmp-settings";
const NTP_SETTINGS: &str = "ntp-settings";
const MAIL_SETTINGS: &str = "mail-settings";
const SYSLOG_SETTINGS: &str = "syslog-settings";
const DHCPV6_DNS: &str = "dhcpv6-dns";
const DHCPV6_POOL: &str = "dhcpv6-address-pool";
const IPV6_DISCOVERY: &str = "ipv6-router-discovery";
const IPV6_ROUTING: &str = "ipv6-routing";
const IPV6_INTERFACES: &str = "ipv6-interfaces";
const IPV4_ROUTING: &str = "ipv4-routing";
const RIPV2_CONFIG: &str = "ripv2-config";
const RIPV1_CONFIG: &str = "ripv1-config";
const RIPNG_CONFIG: &str = "ripng-config";
const OSPF_CONFIG: &str = "ospf-config";
const EIGRP_CONFIG: &str = "eigrp-config";
const HSRP_CONFIG: &str = "hsrp-config";
const DHCP_RELAY: &str = "dhcp-relay";
const ROUTER_DHCP: &str = "router-dhcp";
const SWITCH_VLAN: &str = "switch-vlan-config";
const IPV4_ACL: &str = "ipv4-acl";
const EQUIPMENT_MODELS: &str = "equipment-models";
const MOBILE_WIRELESS_CLIENTS: &str = "mobile-wireless-clients";
const CUSTOM_EQUIPMENT: &str = "custom-equipment";
const INTERNET_CLOUD: &str = "internet-cloud";
const ROUTER_2811: &str = "router-2811-2t";
const CUSTOM_FAST_ETHERNET: &str = "custom-fast-ethernet";
const ETHERNET_BRIDGE: &str = "ethernet-bridge";
const ETHERNET_FIBER: &str = "ethernet-fiber";
const ETHERNET_REPEATER: &str = "ethernet-repeater";
const ETHERNET_HUB: &str = "ethernet-hub";
const L3_SWITCH_MODEL: &str = "l3-switch-model";
const NIM_SLOTS: &str = "nim-slots";
const COMMON_SPANNING_TREE: &str = "common-spanning-tree";
const SWITCH_INTERFACES: &str = "ipv4-switch-interfaces";
const DOT1Q_ROUTING: &str = "ipv4-dot1q-subinterfaces";
const PORT_SECURITY: &str = "access-port-security";
const LINK_DISCOVERY: &str = "link-discovery";
const DYNAMIC_TRUNK: &str = "dynamic-trunk";
const VLAN_DISTRIBUTION: &str = "vlan-distribution";
const LINK_AGGREGATION: &str = "link-aggregation";
const COPPER_EFFECTS: &str = "copper-effects";
const IPV4_FIREWALL: &str = "ipv4-zone-firewall";
const DHCP_SNOOPING: &str = "virtual-dhcp-snooping";
const IPV4_NAT: &str = "ipv4-nat";
const IPV4_INSPECTION: &str = "ipv4-inspection";
const MAX_ARCHIVE: u64 = 80 * 1024 * 1024;
const MAX_META: u64 = 4096;
const MAX_CONFIG: u64 = 72 * 1024 * 1024;
const MAX_TOPOLOGY: u64 = 4 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";
const TOPOLOGY: &str = "topology.json";
const CHECKSUMS: &str = "checksums.json";
const CONFIGS: &str = "configuration.json";
const LEASE_HINTS: &str = "dhcp-lease-hints.json";
const LEASE_HINTS_FEATURE: &str = "dhcp-lease-hints";
const MAX_LEASE_HINTS: u64 = 2 * 1024 * 1024;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lease_hints_sha256: Option<String>,
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn required_features(project: &Project) -> Vec<String> {
    [
        (project.has_host_ipv4(), HOST_IPV4),
        (project.has_host_dns(), HOST_DNS),
        (project.has_serial_clock(), SERIAL_CLOCK),
        (project.has_copper_settings(), COPPER_PORT),
        (project.has_copper_wiring(), COPPER_WIRING),
        (project.has_power_overrides(), DEVICE_POWER),
        (project.has_device_cli_configuration(), DEVICE_CLI),
        (project.has_dhcp_settings(), DHCP_SETTINGS),
        (project.has_dhcp_reservations(), DHCP_RESERVATIONS),
        (project.has_dhcp_option_150(), DHCP_OPTION_150),
        (project.has_dns_settings(), DNS_SETTINGS),
        (project.has_dns_ipv6_records(), DNS_AAAA),
        (project.has_dns_alias_records(), DNS_CNAME),
        (project.has_dns_extra_records(), DNS_EXTRA),
        (project.has_router_dhcp_settings(), ROUTER_DHCP),
        (project.has_http_settings(), HTTP_SETTINGS),
        (project.has_http_assets(), HTTP_ASSETS),
        (project.has_tftp_settings(), TFTP_SETTINGS),
        (project.has_device_files(), DEVICE_FILES),
        (project.has_ftp_settings(), FTP_SETTINGS),
        (project.has_ntp_settings(), NTP_SETTINGS),
        (project.has_snmp_settings(), SNMP_SETTINGS),
        (project.has_aaa_settings(), AAA_SETTINGS),
        (project.has_remote_console(), VIRTUAL_CONSOLE),
        (project.has_management(), DEVICE_MANAGEMENT),
        (
            project.has_extended_management_lines(),
            DEVICE_MANAGEMENT_LINES,
        ),
        (project.has_interface_descriptions(), DEVICE_DESCRIPTIONS),
        (project.has_voip(), VIRTUAL_VOICE),
        (project.has_wireless(), VIRTUAL_WIRELESS),
        (project.has_wireless_ipv4(), VIRTUAL_WIRELESS_IPV4),
        (project.has_syslog_settings(), SYSLOG_SETTINGS),
        (project.has_mail_settings(), MAIL_SETTINGS),
        (project.has_routing_settings(), IPV4_ROUTING),
        (project.has_interface_ipv6(), IPV6_INTERFACES),
        (project.has_ipv6_routing(), IPV6_ROUTING),
        (project.has_ipv6_discovery(), IPV6_DISCOVERY),
        (project.has_dhcpv6_dns(), DHCPV6_DNS),
        (project.has_dhcpv6_pools(), DHCPV6_POOL),
        (project.has_rip_settings(), RIPV2_CONFIG),
        (project.has_ripv1_settings(), RIPV1_CONFIG),
        (project.has_ripng_settings(), RIPNG_CONFIG),
        (project.has_ospf_settings(), OSPF_CONFIG),
        (project.has_eigrp_settings(), EIGRP_CONFIG),
        (project.has_hsrp_settings(), HSRP_CONFIG),
        (project.has_dhcp_relay(), DHCP_RELAY),
        (project.has_switch_vlan(), SWITCH_VLAN),
        (project.has_acl(), IPV4_ACL),
        (project.has_inspection(), IPV4_INSPECTION),
        (project.has_nat(), IPV4_NAT),
        (project.has_firewall(), IPV4_FIREWALL),
        (project.has_dhcp_snooping(), DHCP_SNOOPING),
        (project.has_link_effects(), COPPER_EFFECTS),
        (
            project.nodes().any(|(_, node)| node.model.is_some()),
            EQUIPMENT_MODELS,
        ),
        (
            project.nodes().any(|(_, node)| {
                node.model
                    .is_some_and(netlab_topology::EquipmentModel::is_mobile_client)
            }),
            MOBILE_WIRELESS_CLIENTS,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.model == Some(netlab_topology::EquipmentModel::IpPhone)),
            IP_PHONE_MODEL,
        ),
        (
            project.has_phone_power_settings()
                || project.nodes().any(|(_, node)| {
                    node.model == Some(netlab_topology::EquipmentModel::GenericPoeSwitch)
                }),
            PHONE_POE,
        ),
        (
            project.nodes().any(|(_, node)| node.has_nim_modules()),
            NIM_SLOTS,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.custom_layout().is_some()),
            CUSTOM_EQUIPMENT,
        ),
        (
            project.nodes().any(|(_, node)| {
                node.custom_layout()
                    .is_some_and(|layout| layout.fast_ethernet > 0)
            }),
            CUSTOM_FAST_ETHERNET,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.model == Some(netlab_topology::EquipmentModel::Router2811)),
            ROUTER_2811,
        ),
        (
            project.nodes().any(|(_, node)| {
                node.model == Some(netlab_topology::EquipmentModel::InternetCloud)
            }),
            INTERNET_CLOUD,
        ),
        (project.has_spanning_tree(), COMMON_SPANNING_TREE),
        (project.has_aggregation(), LINK_AGGREGATION),
        (project.has_discovery(), LINK_DISCOVERY),
        (project.has_dtp(), DYNAMIC_TRUNK),
        (project.has_vtp(), VLAN_DISTRIBUTION),
        (project.has_port_security(), PORT_SECURITY),
        (project.has_subinterfaces(), DOT1Q_ROUTING),
        (
            project.nodes().any(|(_, node)| node.supports_svi()),
            L3_SWITCH_MODEL,
        ),
        (project.has_switch_interfaces(), SWITCH_INTERFACES),
        (
            project.nodes().any(|(_, node)| {
                node.model == Some(netlab_topology::EquipmentModel::GenericFiberSwitch)
                    || (node.profile == netlab_topology::Profile::Switch
                        && node.custom_layout().is_some_and(|layout| layout.uplink > 0))
            }),
            ETHERNET_FIBER,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.profile == netlab_topology::Profile::Repeater),
            ETHERNET_REPEATER,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.profile == netlab_topology::Profile::Bridge),
            ETHERNET_BRIDGE,
        ),
        (
            project
                .nodes()
                .any(|(_, node)| node.profile == netlab_topology::Profile::Hub),
            ETHERNET_HUB,
        ),
    ]
    .into_iter()
    .filter(|(present, _)| *present)
    .map(|(_, feature)| feature.into())
    .collect()
}

pub fn write_to<W: Write + Seek>(writer: W, project: &Project) -> Result<W, Error> {
    write_project(writer, project, None)
}

/// Save address preferences separately from immutable project configuration.
/// The empty member is meaningful: explicitly no active leases were saved.
pub fn write_with_lease_hints<W: Write + Seek>(
    writer: W,
    project: &Project,
    hints: &netlab_topology::lease_hints::LeaseHints,
) -> Result<W, Error> {
    write_project(writer, project, Some(hints))
}

fn write_project<W: Write + Seek>(
    writer: W,
    project: &Project,
    hints: Option<&netlab_topology::lease_hints::LeaseHints>,
) -> Result<W, Error> {
    let lease_bytes = if let Some(hints) = hints {
        if !hints.valid() {
            return Err(Error::Invalid("invalid DHCP lease hints"));
        }
        let data = serde_json::to_vec(hints)?;
        if data.len() as u64 > MAX_LEASE_HINTS {
            return Err(Error::Invalid("DHCP lease hints too large"));
        }
        Some(data)
    } else {
        None
    };
    let mut features = required_features(project);
    if lease_bytes.is_some() {
        features.push(LEASE_HINTS_FEATURE.into());
    }
    let manifest = serde_json::to_vec(&Manifest {
        format: FORMAT.into(),
        schema_version: VERSION,
        minimum_reader_version: VERSION,
        required_features: features,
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
        lease_hints_sha256: lease_bytes.as_ref().map(|bytes| sha256(bytes)),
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
    if let Some(data) = lease_bytes {
        zip.start_file(
            LEASE_HINTS,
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
    pub lease_hints: Option<netlab_topology::lease_hints::LeaseHints>,
}

pub fn read_from<R: Read + Seek>(mut reader: R) -> Result<Opened, Error> {
    if reader.seek(std::io::SeekFrom::End(0))? > MAX_ARCHIVE {
        return Err(Error::Invalid("archive too large"));
    }
    reader.rewind()?;
    let mut zip = ZipArchive::new(reader)?;
    if !matches!(zip.len(), 3..=5) {
        return Err(Error::Invalid("unexpected archive members"));
    }
    zip.validate_header_consistency()?;
    let (mut manifest, mut topology, mut checksums, mut configs, mut lease_bytes) =
        (None, None, None, None, None);
    for index in 0..zip.len() {
        let mut file = zip.by_index(index)?;
        let (slot, limit) = match file.name_raw() {
            name if name == MANIFEST.as_bytes() => (&mut manifest, MAX_META),
            name if name == TOPOLOGY.as_bytes() => (&mut topology, MAX_TOPOLOGY),
            name if name == CHECKSUMS.as_bytes() => (&mut checksums, MAX_META),
            name if name == CONFIGS.as_bytes() => (&mut configs, MAX_CONFIG),
            name if name == LEASE_HINTS.as_bytes() => (&mut lease_bytes, MAX_LEASE_HINTS),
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
                    | HOST_DNS
                    | SERIAL_CLOCK
                    | COPPER_PORT
                    | COPPER_WIRING
                    | DEVICE_POWER
                    | DEVICE_CLI
                    | DHCP_SETTINGS
                    | LEASE_HINTS_FEATURE
                    | DHCP_RESERVATIONS
                    | DHCP_OPTION_150
                    | DNS_SETTINGS
                    | DNS_AAAA
                    | DNS_CNAME
                    | DNS_EXTRA
                    | ROUTER_DHCP
                    | HTTP_SETTINGS
                    | HTTP_ASSETS
                    | TFTP_SETTINGS
                    | DEVICE_FILES
                    | FTP_SETTINGS
                    | NTP_SETTINGS
                    | SNMP_SETTINGS
                    | AAA_SETTINGS
                    | VIRTUAL_VOICE
                    | VIRTUAL_CONSOLE
                    | DEVICE_MANAGEMENT
                    | DEVICE_MANAGEMENT_LINES
                    | DEVICE_DESCRIPTIONS
                    | VIRTUAL_WIRELESS
                    | VIRTUAL_WIRELESS_IPV4
                    | SYSLOG_SETTINGS
                    | MAIL_SETTINGS
                    | IPV4_ROUTING
                    | IPV6_INTERFACES
                    | IPV6_ROUTING
                    | IPV6_DISCOVERY
                    | DHCPV6_DNS
                    | DHCPV6_POOL
                    | RIPV2_CONFIG
                    | RIPV1_CONFIG
                    | RIPNG_CONFIG
                    | OSPF_CONFIG
                    | EIGRP_CONFIG
                    | HSRP_CONFIG
                    | DHCP_RELAY
                    | SWITCH_VLAN
                    | IPV4_ACL
                    | IPV4_INSPECTION
                    | IPV4_NAT
                    | IPV4_FIREWALL
                    | DHCP_SNOOPING
                    | COPPER_EFFECTS
                    | EQUIPMENT_MODELS
                    | MOBILE_WIRELESS_CLIENTS
                    | IP_PHONE_MODEL
                    | PHONE_POE
                    | CUSTOM_EQUIPMENT
                    | CUSTOM_FAST_ETHERNET
                    | ROUTER_2811
                    | INTERNET_CLOUD
                    | NIM_SLOTS
                    | COMMON_SPANNING_TREE
                    | LINK_AGGREGATION
                    | LINK_DISCOVERY
                    | DYNAMIC_TRUNK
                    | VLAN_DISTRIBUTION
                    | PORT_SECURITY
                    | DOT1Q_ROUTING
                    | L3_SWITCH_MODEL
                    | SWITCH_INTERFACES
                    | ETHERNET_HUB
                    | ETHERNET_BRIDGE
                    | ETHERNET_REPEATER
                    | ETHERNET_FIBER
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
    let lease_hints = match (migrated, lease_bytes, checksums.lease_hints_sha256) {
        (_, None, None) => None,
        (false, Some(data), Some(checksum)) if sha256(&data) == checksum => {
            let hints: netlab_topology::lease_hints::LeaseHints = serde_json::from_slice(&data)?;
            if !hints.valid() {
                return Err(Error::Invalid("invalid DHCP lease hints"));
            }
            Some(hints)
        }
        _ => {
            return Err(Error::Invalid(
                "DHCP lease hints member or checksum mismatch",
            ));
        }
    };
    let mut features = required_features(&project);
    if lease_hints.is_some() {
        features.push(LEASE_HINTS_FEATURE.into());
    }
    if features != manifest.required_features {
        return Err(Error::Invalid("configuration feature mismatch"));
    }
    Ok(Opened {
        project,
        migrated,
        lease_hints,
    })
}

#[cfg(windows)]
mod windows_files;
#[cfg(windows)]
pub use windows_files::{open_windows_file, validate_windows_directory, validate_windows_file};

pub fn open(path: &Path) -> Result<Opened, Error> {
    #[cfg(windows)]
    let file = open_windows_file(path)?;
    #[cfg(not(windows))]
    let file = {
        use std::fs::File;
        if !path.metadata()?.is_file() {
            return Err(Error::Invalid("not a regular file"));
        }
        File::open(path)?
    };
    read_from(file)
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

pub fn save_with_lease_hints(
    path: &Path,
    project: &Project,
    hints: &netlab_topology::lease_hints::LeaseHints,
) -> Result<(), Error> {
    save_project_using(path, project, Some(hints), |temporary, path| {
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
    save_project_using(path, project, None, replace)
}

fn save_project_using(
    path: &Path,
    project: &Project,
    hints: Option<&netlab_topology::lease_hints::LeaseHints>,
    replace: impl FnOnce(tempfile::NamedTempFile, &Path) -> std::io::Result<()>,
) -> Result<(), Error> {
    #[cfg(windows)]
    validate_windows_file(path, true)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    write_project(temporary.as_file_mut(), project, hints)?;
    temporary.as_file_mut().sync_all()?;
    let reopened = read_from(temporary.as_file_mut())?;
    if reopened.project != *project || reopened.lease_hints.as_ref() != hints {
        return Err(Error::Invalid("round-trip mismatch"));
    }
    #[cfg(windows)]
    validate_windows_file(path, true)?;
    replace(temporary, path)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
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
    fn lease_hint_archive_distinguishes_legacy_empty_and_tampered_preferences() {
        use netlab_topology::lease_hints::{Ipv4Hint, LeaseHints};
        let project = Project::from_topology(fixture());
        let [client, service] = project.links().next().unwrap().1.ends;
        let hint = Ipv4Hint {
            client,
            service,
            relay: None,
            address: "192.0.2.10".parse().unwrap(),
        };
        let hints = LeaseHints {
            ipv4: vec![hint],
            ipv6: vec![],
        };
        let legacy = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap()).unwrap();
        assert_eq!(legacy.lease_hints, None);
        let empty = LeaseHints::default();
        let opened =
            read_from(write_with_lease_hints(Cursor::new(Vec::new()), &project, &empty).unwrap())
                .unwrap();
        assert_eq!(opened.lease_hints, Some(empty));
        let archive = write_with_lease_hints(Cursor::new(Vec::new()), &project, &hints).unwrap();
        let opened = read_from(archive.clone()).unwrap();
        assert_eq!(opened.project, project);
        assert_eq!(opened.lease_hints, Some(hints.clone()));
        let duplicate = LeaseHints {
            ipv4: vec![hint, hint],
            ipv6: vec![],
        };
        assert!(write_with_lease_hints(Cursor::new(Vec::new()), &project, &duplicate).is_err());
        let mut original = ZipArchive::new(archive).unwrap();
        let mut modified = ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..original.len() {
            let mut member = original.by_index(i).unwrap();
            let name = member.name().unwrap().into_owned();
            modified
                .start_file(&name, SimpleFileOptions::default())
                .unwrap();
            if name == LEASE_HINTS {
                modified.write_all(b"{\"ipv4\":[],\"ipv6\":[]}").unwrap();
            } else {
                std::io::copy(&mut member, &mut modified).unwrap();
            }
        }
        assert!(read_from(modified.finish().unwrap()).is_err());
    }

    #[test]
    fn atomic_lease_hint_save_keeps_existing_project_on_failure() {
        use netlab_topology::lease_hints::{Ipv4Hint, LeaseHints};
        let project = Project::from_topology(fixture());
        let [client, service] = project.links().next().unwrap().1.ends;
        let hint = Ipv4Hint {
            client,
            service,
            relay: None,
            address: "192.0.2.10".parse().unwrap(),
        };
        let hints = LeaseHints {
            ipv4: vec![hint],
            ipv6: vec![],
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lease-hints.cnl");
        save_with_lease_hints(&path, &project, &hints).unwrap();
        let opened = open(&path).unwrap();
        assert_eq!(opened.project, project);
        assert_eq!(opened.lease_hints, Some(hints.clone()));
        let original = std::fs::read(&path).unwrap();
        let duplicate = LeaseHints {
            ipv4: vec![hint, hint],
            ipv6: vec![],
        };
        assert!(save_with_lease_hints(&path, &project, &duplicate).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        #[cfg(windows)]
        for unsafe_path in [
            r"\\server\share\lease-hints.cnl",
            r"C:\NUL.cnl",
            r"C:\lease-hints.cnl:stream",
        ] {
            assert!(save_with_lease_hints(Path::new(unsafe_path), &project, &hints).is_err());
        }
    }

    #[test]
    fn router_tagged_interfaces_round_trip_without_changing_legacy_or_startup() {
        use netlab_topology::{
            HostIpv4,
            subinterface::{Config, Id, Interface},
            vlan,
        };
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router".into(),
                position: Position { x: 20, y: 60 },
            })
            .unwrap()
        else {
            panic!("missing router")
        };
        let empty = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(project, empty);
        assert!(!project.has_subinterfaces());
        let [_, switch] = project.links().next().unwrap().1.ends;
        let ipv4 = HostIpv4::new("192.0.2.1".parse().unwrap(), 25).unwrap();
        let interface = Interface {
            id: Id {
                parent: 0,
                vlan: vlan::Id::new(10).unwrap(),
            },
            ipv4,
        };
        let cfg = Config::try_from(vec![interface]).unwrap();
        assert!(
            project
                .set_running_subinterfaces(switch.node, cfg.clone())
                .is_err()
        );
        let serial = Config::try_from(vec![Interface {
            id: Id {
                parent: 2,
                ..interface.id
            },
            ..interface
        }])
        .unwrap();
        assert!(project.set_running_subinterfaces(router, serial).is_err());
        let phys = Endpoint {
            node: router,
            port: 0,
        };
        project
            .set_running_interface_ipv4(phys, Some(ipv4))
            .unwrap();
        assert!(
            project
                .set_running_subinterfaces(router, cfg.clone())
                .is_err()
        );
        project.set_running_interface_ipv4(phys, None).unwrap();
        project
            .set_running_subinterfaces(router, cfg.clone())
            .unwrap();
        assert!(
            project
                .set_running_interface_ipv4(phys, Some(ipv4))
                .is_err()
        );
        assert!(
            project
                .set_running_interface_ipv4(
                    Endpoint {
                        node: router,
                        port: 1
                    },
                    Some(ipv4)
                )
                .is_err()
        );
        assert!(
            required_features(&project)
                .iter()
                .any(|key| key == DOT1Q_ROUTING)
        );
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_subinterfaces(router, Config::default())
            .unwrap();
        project
            .set_running_interface_ipv4(phys, Some(ipv4))
            .unwrap();
        let mut loaded = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(loaded, project);
        assert_eq!(loaded.subinterfaces(router, true), Some(&cfg));
        assert!(loaded.subinterfaces(router, false).is_none());
        loaded.restore_startup(router).unwrap();
        assert_eq!(loaded.subinterfaces(router, false), Some(&cfg));
        assert!(loaded.interface_ipv4(phys, false).is_none());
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
    fn nat_archive_opt_in_preserves_startup_and_rejects_address_conflicts() {
        use netlab_topology::{
            Error as TopologyError, HostIpv4,
            nat::{Config, Mapping},
        };
        let mut project = Project::from_topology(fixture());
        let pc = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing router")
        };
        let policy = Config::new(
            vec![0],
            vec![1],
            vec![Mapping {
                inside: [192, 0, 2, 10].into(),
                translated: [203, 0, 113, 10].into(),
            }],
            None,
        )
        .unwrap();
        assert_eq!(
            project.set_running_nat(pc, Some(policy.clone())),
            Err(TopologyError::InvalidNat)
        );
        assert_eq!(
            project.set_running_nat(router, Some(policy.clone())),
            Err(TopologyError::InvalidNat)
        );
        let inside = Endpoint {
            node: router,
            port: 0,
        };
        let outside = Endpoint {
            node: router,
            port: 1,
        };
        for (port, address) in [(inside, [192, 0, 2, 1]), (outside, [198, 51, 100, 1])] {
            project
                .set_running_interface_ipv4(port, HostIpv4::new(address.into(), 24).ok())
                .unwrap();
        }
        let prior = project.clone();
        let legacy = write_to(Cursor::new(Vec::new()), &prior)
            .unwrap()
            .into_inner();
        for wrong in [2, 4, u16::MAX] {
            let invalid =
                Config::new(vec![0], vec![wrong], policy.static_maps().to_vec(), None).unwrap();
            assert_eq!(
                project.set_running_nat(router, Some(invalid)),
                Err(TopologyError::InvalidNat)
            );
        }
        assert_eq!(project, prior);
        project
            .set_running_nat(router, Some(policy.clone()))
            .unwrap();
        assert_eq!(
            project.set_running_interface_ipv4(outside, None),
            Err(TopologyError::InvalidNat)
        );
        assert_eq!(
            project.set_running_interface_ipv4(
                outside,
                HostIpv4::new([203, 0, 113, 10].into(), 24).ok()
            ),
            Err(TopologyError::InvalidNat)
        );
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == IPV4_NAT)
        );
        project.set_running_nat(router, None).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            legacy
        );
        project
            .set_running_nat(router, Some(policy.clone()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project.set_running_nat(router, None).unwrap();
        project.set_running_interface_ipv4(outside, None).unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(archive).unwrap().project;
        assert_eq!(restored, project);
        assert!(restored.nat(router, false).is_none());
        assert_eq!(restored.nat(router, true), Some(&policy));
        restored.restore_startup(router).unwrap();
        assert_eq!(restored.nat(router, false), Some(&policy));
        assert!(restored.interface_ipv4(outside, false).is_some());
    }

    #[test]
    fn nat_archive_refuses_forged_router_settings() {
        use netlab_topology::ConfigurationSnapshot;
        use serde_json::json;
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing router")
        };
        let pc = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let raw = |node, inside, outside, translated| {
            json!([[node, {
                "running": {
                    "disabled_ports": [],
                    "interface_ipv4": {"0":{"address":"192.0.2.1","prefix":24},"1":{"address":"198.51.100.1","prefix":24}},
                    "nat": {"inside":[inside], "outside":[outside], "static_maps":[{"inside":"192.0.2.10","translated":translated}]}
                }, "startup":{"disabled_ports":[]}
            }]])
        };
        let valid = raw(router.get(), 0, 1, "203.0.113.10");
        let baseline: ConfigurationSnapshot = serde_json::from_value(valid.clone()).unwrap();
        assert!(project.clone().with_configuration(baseline).is_ok());
        for invalid in [
            raw(router.get(), 0, 0, "203.0.113.10"),
            raw(router.get(), 0, 4, "203.0.113.10"),
            raw(router.get(), 0, 1, "198.51.100.1"),
            raw(pc.get(), 0, 1, "203.0.113.10"),
        ] {
            if let Ok(snapshot) = serde_json::from_value::<ConfigurationSnapshot>(invalid) {
                assert!(project.clone().with_configuration(snapshot).is_err());
            }
        }
    }

    #[test]
    fn virtual_dhcp_validation_preserves_startup_and_legacy_archives() {
        use netlab_topology::{
            Error, aggregation,
            dhcp_snooping::{Config, VlanPolicy},
            dtp, vlan,
        };
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let legacy = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let configure = |vlan, port| {
            Config::new(vec![VlanPolicy {
                vlan,
                trusted: vec![port],
                check_arp: true,
            }])
            .unwrap()
        };
        let original = configure(vlan::Id::DEFAULT, switch.port);
        assert_eq!(
            project.set_running_dhcp_snooping(pc.node, Some(original.clone())),
            Err(Error::InvalidDhcpSnooping)
        );
        for invalid in [
            configure(vlan::Id::DEFAULT, 999),
            configure(vlan::Id::new(10).unwrap(), switch.port),
        ] {
            assert_eq!(
                project.set_running_dhcp_snooping(switch.node, Some(invalid)),
                Err(Error::InvalidDhcpSnooping)
            );
        }
        project
            .set_running_dhcp_snooping(switch.node, Some(original.clone()))
            .unwrap();
        let mut trunk = vlan::SwitchConfig::default();
        trunk.set_port(
            switch.port,
            vlan::Port::Trunk {
                native: vlan::Id::DEFAULT,
                allowed: vlan::Allowed::default(),
            },
        );
        assert_eq!(
            project.set_running_switch_vlan(switch.node, trunk.clone()),
            Err(Error::InvalidSwitchVlan)
        );
        let mut dynamic = dtp::Config::default();
        dynamic.set_port(
            switch.port,
            Some(dtp::Port::Dynamic {
                mode: dtp::Mode::Desirable,
                native: vlan::Id::DEFAULT,
                allowed: vlan::Allowed::default(),
            }),
        );
        assert_eq!(
            project.set_running_dtp(switch.node, dynamic),
            Err(Error::InvalidDtp)
        );
        let mut grouped = aggregation::Config::default();
        grouped
            .set(
                aggregation::Group::new(
                    aggregation::Id::new(1).unwrap(),
                    aggregation::Mode::On,
                    vec![switch.port],
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            project.set_running_aggregation(switch.node, grouped),
            Err(Error::InvalidAggregation)
        );
        project
            .set_running_dhcp_snooping(switch.node, None)
            .unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            legacy
        );
        project
            .set_running_dhcp_snooping(switch.node, Some(original.clone()))
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        project
            .set_running_dhcp_snooping(switch.node, None)
            .unwrap();
        project.set_running_switch_vlan(switch.node, trunk).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|f| f == DHCP_SNOOPING)
        );
        let mut opened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(opened, project);
        assert!(opened.dhcp_snooping(switch.node, false).is_none());
        opened.restore_startup(switch.node).unwrap();
        assert_eq!(opened.dhcp_snooping(switch.node, false), Some(&original));
        assert!(opened.switch_vlan(switch.node, false).is_none());
    }

    #[test]
    fn virtual_dhcp_validation_rejects_invalid_trust_in_each_snapshot() {
        use netlab_topology::{ConfigurationSnapshot, vlan};
        use serde_json::json;
        let project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let accepts = |node: netlab_topology::NodeId, row: serde_json::Value, startup| {
            let config = json!({"disabled_ports": [], "dhcp_snooping": {"vlans": [row]}});
            let empty = json!({"disabled_ports":[]});
            let snapshot = if startup {
                json!([[node.get(), {"running":empty, "startup":config}]])
            } else {
                json!([[node.get(), {"running":config, "startup":empty}]])
            };
            serde_json::from_value::<ConfigurationSnapshot>(snapshot)
                .ok()
                .is_some_and(|snapshot| project.clone().with_configuration(snapshot).is_ok())
        };
        for startup in [false, true] {
            let valid =
                json!({"vlan": vlan::Id::DEFAULT, "trusted": [switch.port], "check_arp": false});
            assert!(accepts(switch.node, valid.clone(), startup));
            assert!(!accepts(pc.node, valid, startup));
            for invalid in [
                json!({"vlan": 1, "trusted": [switch.port, switch.port], "check_arp": false}),
                json!({"vlan": 7, "trusted": [switch.port], "check_arp": false}),
                json!({"vlan": 1, "trusted": [999], "check_arp": true}),
                json!({"vlan": 1, "trusted": [switch.port], "check_arp": true, "leases": []}),
            ] {
                assert!(!accepts(switch.node, invalid, startup));
            }
        }
    }

    #[test]
    fn firewall_archive_preserves_startup_and_keeps_legacy_bytes() {
        use netlab_topology::{Error as TopologyError, HostIpv4, firewall::*};
        let mut project = Project::from_topology(fixture());
        let pc = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "ZBF router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let (a, b) = (Zone::try_from(1).unwrap(), Zone::try_from(2).unwrap());
        let rule = Rule {
            from: a,
            to: b,
            protocol: Protocol::Tcp,
            action: Action::Inspect,
        };
        let policy = Config::new(
            vec![Member { port: 0, zone: a }, Member { port: 1, zone: b }],
            vec![rule],
        )
        .unwrap();
        assert_eq!(
            project.set_running_firewall(pc, Some(policy.clone())),
            Err(TopologyError::InvalidFirewall)
        );
        assert_eq!(
            project.set_running_firewall(router, Some(policy.clone())),
            Err(TopologyError::InvalidFirewall)
        );
        let inside = Endpoint {
            node: router,
            port: 0,
        };
        let outside = Endpoint {
            node: router,
            port: 1,
        };
        project
            .set_running_interface_ipv4(inside, HostIpv4::new([192, 0, 2, 1].into(), 24).ok())
            .unwrap();
        project
            .set_running_interface_ipv4(outside, HostIpv4::new([198, 51, 100, 1].into(), 24).ok())
            .unwrap();
        let legacy = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        project
            .set_running_firewall(router, Some(policy.clone()))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|name| name == IPV4_FIREWALL)
        );
        assert_eq!(
            project.set_running_interface_ipv4(outside, None),
            Err(TopologyError::InvalidFirewall)
        );
        project.set_running_firewall(router, None).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            legacy
        );
        project
            .set_running_firewall(router, Some(policy.clone()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project.set_running_firewall(router, None).unwrap();
        project.set_running_interface_ipv4(outside, None).unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut opened = read_from(archive).unwrap().project;
        assert_eq!(opened, project);
        assert!(opened.firewall(router, false).is_none());
        assert_eq!(opened.firewall(router, true), Some(&policy));
        opened.restore_startup(router).unwrap();
        assert_eq!(opened.firewall(router, false), Some(&policy));
        assert!(opened.interface_ipv4(outside, false).is_some());
    }

    #[test]
    fn firewall_archive_rejects_invalid_members_in_both_configurations() {
        use netlab_topology::ConfigurationSnapshot;
        use serde_json::json;
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "ZBF router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let pc = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let check = |node: netlab_topology::NodeId, config: serde_json::Value, starting: bool| {
            let empty = json!({"disabled_ports":[]});
            let snapshot = if starting {
                json!([[node.get(), {"running":empty, "startup":config}]])
            } else {
                json!([[node.get(), {"running":config, "startup":empty}]])
            };
            serde_json::from_value::<ConfigurationSnapshot>(snapshot)
                .ok()
                .is_some_and(|snapshot| project.clone().with_configuration(snapshot).is_ok())
        };
        let valid = json!({
            "disabled_ports": [],
            "interface_ipv4": {"0":{"address":"192.0.2.1","prefix":24},"1":{"address":"198.51.100.1","prefix":24}},
            "firewall": {"members":[{"port":0,"zone":1},{"port":1,"zone":2}],
                         "rules":[{"from":1,"to":2,"protocol":"tcp","action":"inspect"}]}
        });
        for starting in [false, true] {
            assert!(check(router, valid.clone(), starting));
            assert!(!check(pc, valid.clone(), starting));
            for (path, replacement) in [
                ("/firewall/members/1/port", json!(0)),
                ("/firewall/members/1/port", json!(4)),
                ("/firewall/members/1/zone", json!(17)),
                ("/firewall/rules/0/to", json!(3)),
                (
                    "/interface_ipv4",
                    json!({"0":{"address":"192.0.2.1","prefix":24}}),
                ),
            ] {
                let mut invalid = valid.clone();
                *invalid.pointer_mut(path).unwrap() = replacement;
                assert!(!check(router, invalid, starting), "accepted {path}");
            }
        }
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
    fn port_channel_archive_keeps_legacy_and_startup_separate() {
        use netlab_topology::aggregation::{Config, Group, Id, Mode};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let old_archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(old_archive).unwrap().project, project);
        assert!(required_features(&project).is_empty());
        let id = Id::new(1).unwrap();
        let startup = Group::new(id, Mode::On, vec![1, 0]).unwrap();
        let mut config = Config::default();
        config.set(startup).unwrap();
        let before = project.clone();
        assert!(
            project
                .set_running_aggregation(pc.node, config.clone())
                .is_err()
        );
        let mut invalid = config.clone();
        invalid
            .set(Group::new(id, Mode::LacpActive, vec![8]).unwrap())
            .unwrap();
        assert!(
            project
                .set_running_aggregation(switch.node, invalid)
                .is_err()
        );
        assert_eq!(project, before);

        project
            .set_running_aggregation(switch.node, config.clone())
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        let saved = config.clone();
        config
            .set(Group::new(id, Mode::PagpDesirable, vec![1, 2]).unwrap())
            .unwrap();
        project
            .set_running_aggregation(switch.node, config.clone())
            .unwrap();
        assert_eq!(required_features(&project), vec![LINK_AGGREGATION]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.aggregation(switch.node, false), Some(&config));
        assert_eq!(reopened.aggregation(switch.node, true), Some(&saved));
        reopened.restore_startup(switch.node).unwrap();
        assert_eq!(reopened.aggregation(switch.node, false), Some(&saved));
        reopened
            .set_running_aggregation(switch.node, Config::default())
            .unwrap();
        assert_eq!(required_features(&reopened), vec![LINK_AGGREGATION]);
        reopened.copy_running_to_startup(switch.node).unwrap();
        assert!(required_features(&reopened).is_empty());
    }

    #[test]
    fn port_channel_model_rejects_bad_archive_members_and_preserves_canonical_order() {
        use netlab_topology::aggregation::{Config, Error, Group, Id, Mode};
        for value in [
            serde_json::json!({"groups":[{"id":0,"mode":"on","members":[0]}]}),
            serde_json::json!({"groups":[{"id":17,"mode":"on","members":[0]}]}),
            serde_json::json!({"groups":[{"id":1,"mode":"on","members":[]}]}),
            serde_json::json!({"groups":[{"id":1,"mode":"on","members":[0,1,2,3,4,5,6,7,8]}]}),
            serde_json::json!({"groups":[{"id":1,"mode":"on","members":[0,0]}]}),
            serde_json::json!({"groups":[{"id":1,"mode":"on","members":[0]},{"id":1,"mode":"on","members":[1]}]}),
            serde_json::json!({"groups":[{"id":1,"mode":"on","members":[0]},{"id":2,"mode":"lacp-passive","members":[0]}]}),
        ] {
            assert!(serde_json::from_value::<Config>(value).is_err());
        }
        let one = Id::new(1).unwrap();
        let two = Id::new(2).unwrap();
        let mut config = Config::default();
        config
            .set(Group::new(two, Mode::LacpPassive, vec![3, 2]).unwrap())
            .unwrap();
        config
            .set(Group::new(one, Mode::LacpActive, vec![1, 0]).unwrap())
            .unwrap();
        let before = config.clone();
        assert_eq!(
            config.set(Group::new(one, Mode::LacpActive, vec![1, 3]).unwrap()),
            Err(Error::DuplicatePort)
        );
        assert_eq!(config, before);
        assert_eq!(config.groups()[0].members(), &[0, 1]);
        assert_eq!(config.member(3).unwrap().id(), two);
        assert_eq!(config.remove(two).unwrap().members(), &[2, 3]);
        assert!(config.member(3).is_none());
    }

    #[test]
    fn dhcpv6_pool_is_server_only_and_survives_startup_and_archive() {
        use netlab_topology::{
            ConfigurationSnapshot, Error,
            ipv6::{DhcpPool, Network},
        };
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let server = add(Profile::Server, "DHCPv6");
        let pc = add(Profile::Computer, "PC");
        let network = Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap();
        let first = DhcpPool::new(network, "2001:db8:1::10".parse().unwrap(), 32, 60, 120).unwrap();
        let second = DhcpPool::new(network, "2001:db8:1::20".parse().unwrap(), 32, 30, 60).unwrap();
        for target in [pc, Endpoint { port: 1, ..server }] {
            assert_eq!(
                project.set_running_dhcpv6_pool(target, Some(first)),
                Err(Error::InvalidIpv6)
            );
        }
        project
            .set_running_dhcpv6_pool(server, Some(first))
            .unwrap();
        project.copy_running_to_startup(server.node).unwrap();
        project
            .set_running_dhcpv6_pool(server, Some(second))
            .unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(required_features(&reopened), vec![DHCPV6_POOL]);
        assert_eq!(reopened, project);
        assert_eq!(
            reopened.active_dhcpv6_pools().collect::<Vec<_>>(),
            [(server, second)]
        );
        assert_eq!(reopened.dhcpv6_pool(server, true), Some(first));
        reopened.set_running_dhcpv6_pool(server, None).unwrap();
        assert_eq!(required_features(&reopened), vec![DHCPV6_POOL]);
        reopened.restore_startup(server.node).unwrap();
        assert_eq!(reopened.dhcpv6_pool(server, false), Some(first));
        reopened.set_running_dhcpv6_pool(server, None).unwrap();
        reopened.copy_running_to_startup(server.node).unwrap();
        assert!(required_features(&reopened).is_empty());

        let valid = serde_json::to_string(&first).unwrap();
        let bad = valid.replace("2001:db8:1::10", "2001:db8:2::10");
        for ports in [
            format!(r#"{{"0":{valid},"0":{valid}}}"#),
            format!(r#"{{"0":{bad}}}"#),
        ] {
            let snapshot = format!(
                r#"[[1,{{"running":{{"disabled_ports":[],"dhcpv6_pools":{ports}}},"startup":{{"disabled_ports":[]}}}}]]"#
            );
            assert!(serde_json::from_str::<ConfigurationSnapshot>(&snapshot).is_err());
        }
    }

    #[test]
    fn dhcpv6_dns_config_is_server_only_and_survives_startup_and_archive() {
        use netlab_topology::{ConfigurationSnapshot, Error, ipv6::DhcpDns};
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let server = add(Profile::Server, "DNS");
        let pc = add(Profile::Computer, "PC");
        let r1 = add(Profile::Router, "R1");
        let a = "2001:db8::53".parse().unwrap();
        let b = "2001:db8::54".parse().unwrap();
        for invalid in [
            vec![],
            vec![a, a],
            vec![a; 5],
            vec!["ff02::1".parse().unwrap()],
            vec!["::ffff:192.0.2.9".parse().unwrap()],
        ] {
            assert_eq!(DhcpDns::new(invalid), Err(Error::InvalidIpv6));
        }
        let first = DhcpDns::new(vec![a, b]).unwrap();
        let second = DhcpDns::new(vec![b]).unwrap();
        assert!(required_features(&project).is_empty());
        for target in [
            pc,
            r1,
            Endpoint {
                node: server.node,
                port: 1,
            },
        ] {
            assert_eq!(
                project.set_running_dhcpv6_dns(target, Some(first.clone())),
                Err(Error::InvalidIpv6)
            );
        }
        project
            .set_running_dhcpv6_dns(server, Some(first.clone()))
            .unwrap();
        project.copy_running_to_startup(server.node).unwrap();
        project
            .set_running_dhcpv6_dns(server, Some(second.clone()))
            .unwrap();
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(required_features(&reopened), vec![DHCPV6_DNS]);
        assert_eq!(reopened, project);
        assert_eq!(reopened.dhcpv6_dns(server, true), Some(&first));
        assert_eq!(
            reopened.active_dhcpv6_dns().collect::<Vec<_>>(),
            vec![(server, &second)]
        );
        reopened.set_running_dhcpv6_dns(server, None).unwrap();
        assert_eq!(required_features(&reopened), vec![DHCPV6_DNS]);
        reopened.restore_startup(server.node).unwrap();
        assert_eq!(reopened.dhcpv6_dns(server, false), Some(&first));
        reopened.set_running_dhcpv6_dns(server, None).unwrap();
        reopened.copy_running_to_startup(server.node).unwrap();
        assert!(required_features(&reopened).is_empty());
        for ports in [
            r#"{"0":{"resolvers":["2001:db8::53"]},"0":{"resolvers":["2001:db8::54"]}}"#,
            r#"{"0":{"resolvers":[]}}"#,
            r#"{"0":{"resolvers":["2001:db8::53"],"lease":20}}"#,
        ] {
            let snapshot = format!(
                r#"[[1,{{"running":{{"disabled_ports":[],"dhcpv6_dns":{ports}}},"startup":{{"disabled_ports":[]}}}}]]"#
            );
            assert!(serde_json::from_str::<ConfigurationSnapshot>(&snapshot).is_err());
        }
    }

    #[test]
    fn ipv6_discovery_settings_persist_without_addresses_or_routes() {
        use netlab_topology::{
            Error,
            ipv6::{AdvertisedPrefix, Discovery, Network},
        };
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("missing device")
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "PC");
        let server = add(Profile::Server, "Server");
        let router = add(Profile::Router, "R1");
        let switch = add(Profile::Switch, "SW1");
        let prefix = AdvertisedPrefix {
            network: Network::new("2001:db8:20::".parse().unwrap(), 64).unwrap(),
            on_link: true,
            autonomous: true,
            valid_seconds: 3600,
            preferred_seconds: 1800,
        };
        let advertisement = |lifetime, prefix| Discovery::Advertise {
            router_lifetime_seconds: lifetime,
            prefix: Some(prefix),
        };
        let configured = advertisement(900, prefix);
        assert!(required_features(&project).is_empty());
        for (port, mode) in [
            (pc, configured),
            (router, Discovery::Automatic {}),
            (switch, Discovery::Automatic {}),
            (
                Endpoint {
                    node: router.node,
                    port: 250,
                },
                configured,
            ),
            (router, advertisement(9001, prefix)),
            (
                router,
                advertisement(
                    900,
                    AdvertisedPrefix {
                        preferred_seconds: 3601,
                        ..prefix
                    },
                ),
            ),
            (
                router,
                advertisement(
                    900,
                    AdvertisedPrefix {
                        network: Network::new("fe80::".parse().unwrap(), 64).unwrap(),
                        ..prefix
                    },
                ),
            ),
            (
                router,
                advertisement(
                    900,
                    AdvertisedPrefix {
                        network: Network::new("2001:db8::".parse().unwrap(), 48).unwrap(),
                        ..prefix
                    },
                ),
            ),
        ] {
            assert_eq!(
                project.set_running_ipv6_discovery(port, Some(mode)),
                Err(Error::InvalidIpv6)
            );
        }
        for end in [pc, server] {
            project
                .set_running_ipv6_discovery(end, Some(Discovery::Automatic {}))
                .unwrap();
            project.copy_running_to_startup(end.node).unwrap();
        }
        project
            .set_running_ipv6_discovery(router, Some(configured))
            .unwrap();
        project.copy_running_to_startup(router.node).unwrap();
        project
            .set_running_ipv6_discovery(router, Some(advertisement(0, prefix)))
            .unwrap();
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(required_features(&reopened), vec![IPV6_DISCOVERY]);
        assert_eq!(
            reopened.ipv6_discovery(router, false),
            Some(advertisement(0, prefix))
        );
        assert_eq!(reopened.ipv6_discovery(router, true), Some(configured));
        assert_eq!(
            reopened.ipv6_discovery(pc, false),
            Some(Discovery::Automatic {})
        );
        for end in [pc, server, router] {
            assert!(reopened.interface_ipv6(end, false).is_none());
            assert!(reopened.ipv6_gateway(end.node, false).is_none());
            assert!(reopened.ipv6_routes(end.node, false).is_none());
        }
        reopened.set_running_ipv6_discovery(router, None).unwrap();
        assert_eq!(reopened.ipv6_discovery(router, false), None);
        reopened.restore_startup(router.node).unwrap();
        assert_eq!(reopened.ipv6_discovery(router, false), Some(configured));
        for end in [pc, server, router] {
            reopened.set_running_ipv6_discovery(end, None).unwrap();
            reopened.copy_running_to_startup(end.node).unwrap();
        }
        assert!(required_features(&reopened).is_empty());
    }

    #[test]
    fn ipv6_discovery_archive_rejects_duplicate_and_unrecognized_configuration() {
        use netlab_topology::ConfigurationSnapshot;
        for ports in [
            r#"{"0":{"mode":"automatic"},"0":{"mode":"automatic"}}"#,
            r#"{"0":{"mode":"host-learned","address":"2001:db8::1"}}"#,
            r#"{"0":{"mode":"automatic","address":"2001:db8::1"}}"#,
        ] {
            let snapshot = format!(
                r#"[[1,{{"running":{{"disabled_ports":[],"ipv6_discovery":{ports}}},"startup":{{"disabled_ports":[]}}}}]]"#
            );
            assert!(
                serde_json::from_str::<ConfigurationSnapshot>(&snapshot).is_err(),
                "{ports}"
            );
        }
    }

    #[test]
    fn ipv6_static_route_lanes_survive_reopen_and_never_resolve_over_disabled_ports() {
        use netlab_topology::{
            Error,
            ipv6::{Address, ConfiguredRoute, HostGateway, Interface, Network, RouteTable},
        };
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("missing device")
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "PC");
        let router = add(Profile::Router, "Router");
        let parse = |value: &str| value.parse::<std::net::Ipv6Addr>().unwrap();
        let target = parse("2001:db8:99::4");
        let gateway = |port, address| HostGateway {
            port,
            next_hop: parse(address),
        };
        let route = |port| ConfiguredRoute {
            destination: Network::new(std::net::Ipv6Addr::UNSPECIFIED, 0).unwrap(),
            next_hop: parse("fe80::a"),
            port,
        };
        let mut table = RouteTable::default();
        assert_eq!(table.put(route(None)), Err(Error::InvalidRoute));
        table.put(route(Some(250))).unwrap();
        assert_eq!(
            project.set_running_ipv6_routes(router.node, table.clone()),
            Err(Error::InvalidRoute)
        );
        table.put(route(Some(0))).unwrap();
        assert_eq!(
            project.set_running_ipv6_routes(pc.node, table.clone()),
            Err(Error::InvalidRoute)
        );
        assert_eq!(
            project.set_running_ipv6_gateway(pc.node, Some(gateway(0, "::ffff:192.0.2.1"))),
            Err(Error::InvalidRoute)
        );
        assert_eq!(
            project.set_running_ipv6_gateway(router.node, Some(gateway(0, "fe80::b"))),
            Err(Error::InvalidRoute)
        );
        project
            .set_running_ipv6_routes(router.node, table.clone())
            .unwrap();
        project
            .set_running_ipv6_gateway(pc.node, Some(gateway(0, "fe80::b")))
            .unwrap();
        for (port, local_address) in [(pc, "fe80::a"), (router, "fe80::b")] {
            project
                .set_running_interface_ipv6(
                    port,
                    Interface::new(None, Address::new(parse(local_address), 64)),
                )
                .unwrap();
            project.copy_running_to_startup(port.node).unwrap();
        }
        project
            .apply(Command::Connect {
                a: pc,
                b: router,
                cable: None,
            })
            .unwrap();
        let write = |p| write_to(Cursor::new(Vec::new()), p).unwrap();
        assert!(required_features(&project).contains(&IPV6_ROUTING.into()));
        assert_eq!(
            project
                .select_ipv6_route(pc.node, target, Some(pc))
                .unwrap()
                .next_hop,
            parse("fe80::b")
        );
        assert_eq!(
            project.select_ipv6_route(pc.node, target, Some(router)),
            None
        );
        project
            .set_running_ipv6_routes(router.node, RouteTable::default())
            .unwrap();
        let mut reopened = read_from(write(&project)).unwrap().project;
        assert_eq!(reopened, project);
        assert!(reopened.ipv6_routes(router.node, false).is_none());
        assert_eq!(reopened.ipv6_routes(router.node, true), Some(&table));
        reopened.restore_startup(router.node).unwrap();
        assert_eq!(
            reopened
                .select_ipv6_route(router.node, target, None)
                .unwrap()
                .next_hop,
            parse("fe80::a")
        );
        reopened.set_running_port(pc, false).unwrap();
        assert_eq!(reopened.select_ipv6_route(router.node, target, None), None);
        assert_eq!(reopened.ipv6_routes(router.node, false), Some(&table));
        reopened.set_running_port(pc, true).unwrap();
        assert!(
            reopened
                .select_ipv6_route(router.node, target, None)
                .is_some()
        );
        assert_eq!(
            reopened.select_ipv6_route(router.node, parse("fe80::a"), None),
            None
        );
        assert!(
            reopened
                .select_ipv6_route(router.node, parse("fe80::a"), Some(router))
                .unwrap()
                .connected
        );
        assert!(
            serde_json::from_value::<RouteTable>(serde_json::json!([
                route(Some(0)),
                route(Some(0))
            ]))
            .is_err()
        );
        let malformed = serde_json::json!([{
            "destination": {"address":"2001:db8::1", "prefix":64}, "next_hop":"fe80::a", "port":0
        }]);
        assert!(serde_json::from_value::<RouteTable>(malformed).is_err());
    }

    #[test]
    fn ipv6_interfaces_are_typed_scoped_and_persist_without_learning() {
        use netlab_topology::{
            Endpoint, Error,
            ipv6::{Address, Interface},
        };
        let addr = |value: &str| Address::new(value.parse().unwrap(), 64).unwrap();
        let global = addr("2001:db8:1::1");
        let link_local = addr("fe80::1");
        assert!(Interface::new(Some(link_local), None).is_none());
        assert!(Interface::new(None, Some(global)).is_none());
        for malformed in [
            serde_json::json!({}),
            serde_json::json!({"unicast":{"address":"2001:db8:1::1","prefix":129}}),
            serde_json::json!({"link_local":{"address":"fe80::1","prefix":64},"neighbors":[]}),
        ] {
            assert!(serde_json::from_value::<Interface>(malformed).is_err());
        }
        let cfg = Interface::new(Some(global), Some(link_local)).unwrap();
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        assert!(required_features(&project).is_empty());
        let original = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(original).unwrap().project, project);
        assert_eq!(
            project.set_running_interface_ipv6(switch, Some(cfg)),
            Err(Error::InvalidIpv6)
        );
        project.set_running_interface_ipv6(pc, Some(cfg)).unwrap();
        assert_eq!(
            project.active_ipv6_addresses(pc.node),
            [(pc, global), (pc, link_local)]
        );
        project.set_running_port(switch, false).unwrap();
        assert!(project.active_ipv6_addresses(pc.node).is_empty());
        assert_eq!(project.interface_ipv6(pc, true), None);
        project.copy_running_to_startup(pc.node).unwrap();
        project.set_running_interface_ipv6(pc, None).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == IPV6_INTERFACES)
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut opened = read_from(archive).unwrap().project;
        assert_eq!(opened, project);
        assert_eq!(opened.interface_ipv6(pc, false), None);
        assert_eq!(opened.interface_ipv6(pc, true), Some(cfg));
        opened.restore_startup(pc.node).unwrap();
        opened.set_running_port(switch, true).unwrap();
        assert_eq!(
            opened.active_ipv6_addresses(pc.node),
            [(pc, global), (pc, link_local)]
        );
        let mut illegal = serde_json::to_value(opened.configuration_snapshot()).unwrap();
        for entry in illegal.as_array_mut().unwrap() {
            if entry[0] == serde_json::to_value(pc.node).unwrap() {
                entry[0] = serde_json::to_value(switch.node).unwrap();
            }
        }
        let remapped = serde_json::from_value(illegal).unwrap();
        assert!(
            Project::from_topology(fixture())
                .with_configuration(remapped)
                .is_err()
        );

        let Applied::NodeAdded(router) = opened
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router not created");
        };
        let eth0 = Endpoint {
            node: router,
            port: 0,
        };
        let eth1 = Endpoint {
            node: router,
            port: 1,
        };
        let serial = Endpoint {
            node: router,
            port: 2,
        };
        assert_eq!(
            opened.set_running_interface_ipv6(serial, Some(cfg)),
            Err(Error::InvalidIpv6)
        );
        opened.set_running_interface_ipv6(eth0, Some(cfg)).unwrap();
        assert_eq!(
            opened.set_running_interface_ipv6(eth1, Some(cfg)),
            Err(Error::InvalidIpv6)
        );
        assert_eq!(opened.interface_ipv6(eth1, false), None);
        let scoped = Interface::new(None, Some(link_local)).unwrap();
        opened
            .set_running_interface_ipv6(eth1, Some(scoped))
            .unwrap();
        assert_eq!(opened.interface_ipv6(eth1, false), Some(scoped));
    }

    #[test]
    fn vlan_distribution_settings_validate_and_round_trip_without_learning() {
        use netlab_topology::{
            Error,
            vtp::{Config, Mode},
        };
        for domain in ["", "-edge", "_edge", "A B", "учебный", "a.example"] {
            assert!(Config::new(domain.to_owned(), Mode::Server).is_none());
        }
        for value in [
            serde_json::json!({"domain":"Campus A","mode":"server"}),
            serde_json::json!({"domain":"a","mode":"bogus"}),
            serde_json::json!({"domain":"a","mode":"client","learned":[]}),
        ] {
            assert!(serde_json::from_value::<Config>(value).is_err());
        }
        assert!(Config::new("x".repeat(33), Mode::Client).is_none());
        assert!(Config::new("x".repeat(32), Mode::Client).is_some());
        let make = |mode| Config::new("Campus_A-1".to_owned(), mode).unwrap();
        let server = make(Mode::Server);
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let clean = project.configuration_snapshot();
        assert_eq!(
            project.set_running_vtp(pc.node, Some(server.clone())),
            Err(Error::InvalidVtp),
        );
        assert_eq!(project.configuration_snapshot(), clean);
        let mut invalid_device = Project::from_topology(fixture());
        invalid_device
            .set_running_vtp(switch.node, Some(server.clone()))
            .unwrap();
        let snapshot = invalid_device.configuration_snapshot();
        let mut illegal = serde_json::to_value(snapshot).unwrap();
        illegal[0][0] = serde_json::to_value(pc.node).unwrap();
        let remapped = serde_json::from_value(illegal).unwrap();
        assert!(
            Project::from_topology(fixture())
                .with_configuration(remapped)
                .is_err()
        );

        project
            .set_running_vtp(switch.node, Some(server.clone()))
            .unwrap();
        assert!(project.vtp(switch.node, true).is_none());
        project.copy_running_to_startup(switch.node).unwrap();
        let client = make(Mode::Client);
        project
            .set_running_vtp(switch.node, Some(client.clone()))
            .unwrap();
        assert_eq!(required_features(&project).as_slice(), [VLAN_DISTRIBUTION]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut opened = read_from(archive).unwrap().project;
        assert_eq!(opened, project);
        assert_eq!(opened.vtp(switch.node, false), Some(&client));
        assert_eq!(opened.vtp(switch.node, true), Some(&server));
        assert!(opened.switch_vlan(switch.node, false).is_none());
        opened.restore_startup(switch.node).unwrap();
        assert_eq!(opened.vtp(switch.node, false), Some(&server));
        let off = make(Mode::Off);
        opened
            .set_running_vtp(switch.node, Some(off.clone()))
            .unwrap();
        assert_eq!(opened.vtp(switch.node, false), Some(&off));
        opened.set_running_vtp(switch.node, None).unwrap();
        opened.copy_running_to_startup(switch.node).unwrap();
        assert!(!opened.has_vtp());
        assert!(required_features(&opened).is_empty());
    }

    #[test]
    fn virtual_trunk_preferences_round_trip_and_reject_conflicting_edits() {
        use netlab_topology::{Error, aggregation, dtp, port_security, vlan};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let mut dynamic = dtp::Config::default();
        dynamic.set_port(
            switch.port,
            Some(dtp::Port::Dynamic {
                mode: dtp::Mode::Desirable,
                native: vlan::Id::DEFAULT,
                allowed: vlan::Allowed::Only(
                    [vlan::Id::DEFAULT, vlan::Id::new(10).unwrap()].into(),
                ),
            }),
        );
        let original = project.clone();
        let mut invalid_port = dynamic.clone();
        invalid_port.set_port(1000, Some(dtp::Port::OfferTrunk));
        assert_eq!(
            project.set_running_dtp(pc.node, dynamic.clone()),
            Err(Error::InvalidDtp)
        );
        assert_eq!(
            project.set_running_dtp(switch.node, invalid_port),
            Err(Error::InvalidDtp)
        );
        let mut offer = dtp::Config::default();
        offer.set_port(switch.port, Some(dtp::Port::OfferTrunk));
        assert_eq!(
            project.set_running_dtp(switch.node, offer.clone()),
            Err(Error::InvalidDtp)
        );
        assert_eq!(project, original);

        let mut vlan = vlan::SwitchConfig::default();
        vlan.set_port(
            switch.port,
            vlan::Port::Trunk {
                native: vlan::Id::DEFAULT,
                allowed: vlan::Allowed::default(),
            },
        );
        let mut secure = port_security::Config::default();
        secure.set_port(
            switch.port,
            Some(
                port_security::Port::new(1, port_security::Violation::Restrict, Vec::new())
                    .unwrap(),
            ),
        );
        let mut grouped = aggregation::Config::default();
        grouped
            .set(
                aggregation::Group::new(
                    aggregation::Id::new(1).unwrap(),
                    aggregation::Mode::On,
                    vec![switch.port],
                )
                .unwrap(),
            )
            .unwrap();
        project
            .set_running_port_security(switch.node, secure.clone())
            .unwrap();
        assert_eq!(
            project.set_running_dtp(switch.node, dynamic.clone()),
            Err(Error::InvalidDtp)
        );
        project
            .set_running_port_security(switch.node, port_security::Config::default())
            .unwrap();
        project
            .set_running_aggregation(switch.node, grouped.clone())
            .unwrap();
        assert_eq!(
            project.set_running_dtp(switch.node, dynamic.clone()),
            Err(Error::InvalidDtp)
        );
        project
            .set_running_aggregation(switch.node, aggregation::Config::default())
            .unwrap();

        project
            .set_running_dtp(switch.node, dynamic.clone())
            .unwrap();
        let before = project.clone();
        assert_eq!(
            project.set_running_switch_vlan(switch.node, vlan.clone()),
            Err(Error::InvalidSwitchVlan)
        );
        assert_eq!(
            project.set_running_port_security(switch.node, secure),
            Err(Error::InvalidPortSecurity)
        );
        assert_eq!(
            project.set_running_aggregation(switch.node, grouped),
            Err(Error::InvalidAggregation)
        );
        assert_eq!(project, before);
        project.copy_running_to_startup(switch.node).unwrap();
        project
            .set_running_dtp(switch.node, dtp::Config::default())
            .unwrap();
        project
            .set_running_switch_vlan(switch.node, vlan.clone())
            .unwrap();
        assert_eq!(
            project.set_running_dtp(switch.node, dynamic.clone()),
            Err(Error::InvalidDtp)
        );
        project.set_running_dtp(switch.node, offer.clone()).unwrap();
        assert_eq!(
            project.set_running_switch_vlan(switch.node, vlan::SwitchConfig::default()),
            Err(Error::InvalidSwitchVlan)
        );
        assert_eq!(
            required_features(&project)
                .iter()
                .filter(|f| f.as_str() == DYNAMIC_TRUNK)
                .count(),
            1
        );
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.dtp(switch.node, false), Some(&offer));
        assert_eq!(reopened.dtp(switch.node, true), Some(&dynamic));
        reopened.restore_startup(switch.node).unwrap();
        assert_eq!(reopened.dtp(switch.node, false), Some(&dynamic));
        assert!(reopened.switch_vlan(switch.node, false).is_none());
        reopened
            .set_running_dtp(switch.node, dtp::Config::default())
            .unwrap();
        reopened.copy_running_to_startup(switch.node).unwrap();
        assert!(
            !required_features(&reopened)
                .iter()
                .any(|f| f == DYNAMIC_TRUNK)
        );
    }

    #[test]
    fn secure_access_ports_round_trip_and_reject_incompatible_edits() {
        use netlab_topology::{aggregation, port_security, vlan};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        assert!(!project.has_port_security());
        let mut policy = port_security::Config::default();
        policy.set_port(
            switch.port,
            Some(
                port_security::Port::new(
                    2,
                    port_security::Violation::Restrict,
                    vec![[2, 0, 0, 0, 0, 1]],
                )
                .unwrap(),
            ),
        );
        assert!(
            project
                .set_running_port_security(pc.node, policy.clone())
                .is_err()
        );
        project
            .set_running_port_security(switch.node, policy.clone())
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        let mut vlans = vlan::SwitchConfig::default();
        vlans.set_port(
            switch.port,
            vlan::Port::Trunk {
                native: vlan::Id::new(1).unwrap(),
                allowed: vlan::Allowed::default(),
            },
        );
        let mut aggregate = aggregation::Config::default();
        aggregate
            .set(
                aggregation::Group::new(
                    aggregation::Id::new(1).unwrap(),
                    aggregation::Mode::On,
                    vec![switch.port],
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            project
                .set_running_switch_vlan(switch.node, vlans.clone())
                .is_err()
        );
        assert!(
            project
                .set_running_aggregation(switch.node, aggregate.clone())
                .is_err()
        );
        project
            .set_running_port_security(switch.node, port_security::Config::default())
            .unwrap();
        project.set_running_switch_vlan(switch.node, vlans).unwrap();
        assert!(
            project
                .set_running_port_security(switch.node, policy.clone())
                .is_err()
        );
        project
            .set_running_switch_vlan(switch.node, vlan::SwitchConfig::default())
            .unwrap();
        project
            .set_running_aggregation(switch.node, aggregate)
            .unwrap();
        assert!(
            project
                .set_running_port_security(switch.node, policy.clone())
                .is_err()
        );
        let reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(project, reopened);
        assert!(reopened.port_security(switch.node, false).is_none());
        assert_eq!(reopened.port_security(switch.node, true), Some(&policy));
    }

    #[test]
    fn discovery_settings_are_opt_in_copper_only_and_round_trip() {
        use netlab_topology::discovery::{Config, Direction, Port, Protocol};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let old_archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(old_archive).unwrap().project, project);
        assert!(!project.has_discovery());
        assert!(
            !required_features(&project)
                .iter()
                .any(|feature| feature == LINK_DISCOVERY)
        );
        let mut running = Config::default();
        running.cdp_enabled = true;
        running.lldp_enabled = true;
        let mut invalid = running.clone();
        invalid.set_port(
            u16::MAX,
            Port {
                cdp_disabled: true,
                ..Port::default()
            },
        );
        assert!(project.set_running_discovery(switch.node, invalid).is_err());
        assert!(
            project
                .set_running_discovery(pc.node, running.clone())
                .is_err()
        );
        assert!(!project.has_discovery());
        project
            .set_running_discovery(switch.node, running.clone())
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        let startup = running.clone();
        running.set_port(
            switch.port,
            Port {
                cdp_disabled: true,
                lldp: Direction::Transmit,
            },
        );
        project
            .set_running_discovery(switch.node, running.clone())
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == LINK_DISCOVERY)
        );
        let mut stored = write_to(Cursor::new(Vec::new()), &project).unwrap();
        stored.set_position(0);
        let reopened = read_from(stored).unwrap().project;
        let settings = reopened.discovery(switch.node, false).unwrap();
        assert_eq!(settings, &running);
        assert_eq!(
            settings.direction(Protocol::Cdp, switch.port),
            Direction::Off
        );
        assert_eq!(
            settings.direction(Protocol::Lldp, switch.port),
            Direction::Transmit
        );
        assert_eq!(reopened.discovery(switch.node, true), Some(&startup));
    }

    #[test]
    fn common_spanning_tree_settings_are_bounded_and_round_trip() {
        use netlab_topology::spanning_tree::{Config, Mode, PathCost, Priority};
        let mut project = Project::from_topology(fixture());
        let [pc, switch] = project.links().next().unwrap().1.ends;
        let mut saved = Config::new(Mode::Stp);
        assert!(
            project
                .set_running_spanning_tree(pc.node, Some(saved.clone()))
                .is_err()
        );
        saved.set_path_cost(u16::MAX, PathCost::new(10));
        assert!(
            project
                .set_running_spanning_tree(switch.node, Some(saved.clone()))
                .is_err()
        );
        assert!(!project.has_spanning_tree());
        saved.set_path_cost(u16::MAX, None);
        saved.set_path_cost(switch.port, PathCost::new(31));
        saved.priority = Priority::new(8192).unwrap();
        project
            .set_running_spanning_tree(switch.node, Some(saved.clone()))
            .unwrap();
        project.copy_running_to_startup(switch.node).unwrap();
        let running = Config::new(Mode::Rstp);
        project
            .set_running_spanning_tree(switch.node, Some(running.clone()))
            .unwrap();
        assert_eq!(required_features(&project), vec![COMMON_SPANNING_TREE]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.spanning_tree(switch.node, false), Some(&running));
        assert_eq!(reopened.spanning_tree(switch.node, true), Some(&saved));
        reopened.restore_startup(switch.node).unwrap();
        assert_eq!(reopened.spanning_tree(switch.node, false), Some(&saved));
        assert_eq!(saved.path_cost(switch.port).map(u32::from), Some(31));
        reopened
            .set_running_spanning_tree(switch.node, None)
            .unwrap();
        reopened.copy_running_to_startup(switch.node).unwrap();
        assert!(required_features(&reopened).is_empty());
        for (priority, cost) in [(4097, 1_u32), (65535, 1), (8192, 0), (8192, 200_000_001)] {
            let raw =
                serde_json::json!({"mode":"rstp", "priority":priority, "path_cost":{"0":cost}});
            assert!(serde_json::from_value::<Config>(raw).is_err());
        }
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
    fn second_nim_slot_round_trips_without_reindexing() {
        use netlab_topology::{EquipmentModel, Medium, NimModule, NimSlot};
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(node) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Router4331,
                name: "R1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing router")
        };
        assert_eq!(
            project.set_nim_module(node, NimSlot::Two, Some(NimModule::Serial2T)),
            Err(netlab_topology::Error::NimRequiresPowerOff)
        );
        project.set_power(node, false).unwrap();
        project
            .set_nim_module(node, NimSlot::Two, Some(NimModule::Serial2T))
            .unwrap();
        let layout = project.node(node).unwrap().ports();
        assert_eq!(
            layout.iter().map(|(id, _)| id).collect::<Vec<_>>(),
            [0, 1, 2, 5, 6, 7]
        );
        assert_eq!(layout.get(7).unwrap().name, "GigabitEthernet0/0/2");
        assert!(layout.get(3).is_none());
        assert_eq!(layout.get(6).unwrap().name, "Serial0/2/1");
        assert_eq!(layout.get(5).unwrap().medium, Medium::Serial);
        let remote = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R2".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap();
        let Applied::NodeAdded(remote) = remote else {
            panic!("missing peer");
        };
        let local = Endpoint { node, port: 6 };
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect {
                a: local,
                b: Endpoint {
                    node: remote,
                    port: 2,
                },
                cable: Some(Medium::Serial),
            })
            .unwrap()
        else {
            panic!("missing serial link");
        };
        assert_eq!(
            project.set_nim_module(node, NimSlot::Two, None),
            Err(netlab_topology::Error::PortOccupied)
        );
        assert!(
            required_features(&project)
                .iter()
                .any(|name| name == NIM_SLOTS)
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(archive).unwrap().project, project);
        project.apply(Command::Disconnect(link)).unwrap();
        project
            .set_running_interface_ipv4(
                local,
                Some(netlab_topology::HostIpv4::new("192.0.2.1".parse().unwrap(), 30).unwrap()),
            )
            .unwrap();
        project.copy_running_to_startup(node).unwrap();
        project.set_running_interface_ipv4(local, None).unwrap();
        let before = project.clone();
        assert_eq!(
            project.set_nim_module(node, NimSlot::Two, None),
            Err(netlab_topology::Error::NimPortConfigured)
        );
        assert_eq!(project, before);
        let copy = project
            .copy_device(node, "R3".into(), Position { x: 16, y: 0 })
            .unwrap();
        assert_eq!(
            project.node(copy).unwrap().nim_module(NimSlot::Two),
            Some(NimModule::Serial2T)
        );
        assert_eq!(
            project.interface_ipv4(
                Endpoint {
                    node: copy,
                    port: 6
                },
                true
            ),
            project.interface_ipv4(local, true)
        );
        project.copy_running_to_startup(node).unwrap();
        project.set_nim_module(node, NimSlot::Two, None).unwrap();
        assert!(project.node(node).unwrap().port(6).is_none());
    }

    #[test]
    fn named_switch_model_round_trips_with_port_configuration() {
        use netlab_topology::{CopperSettings, Duplex, EquipmentModel};
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(node) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: "Named switch".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing model")
        };
        let desc = project.node(node).unwrap().ports();
        assert_eq!(desc.iter().count(), 27);
        assert_eq!(desc.get(23).unwrap().name, "FastEthernet0/24");
        assert_eq!(desc.get(24).unwrap().name, "GigabitEthernet0/1");
        assert_eq!(
            desc.get(26).unwrap().medium,
            netlab_topology::Medium::Console
        );
        let full = CopperSettings {
            speed_mbps: 1000,
            duplex: Duplex::Full,
            ..Default::default()
        };
        assert_eq!(
            project.set_running_copper(Endpoint { node, port: 23 }, full),
            Err(netlab_topology::Error::InvalidCopperSettings)
        );
        project
            .set_running_copper(Endpoint { node, port: 24 }, full)
            .unwrap();
        project.copy_running_to_startup(node).unwrap();
        let other = project
            .copy_device(node, "Duplicated switch".into(), Position { x: 0, y: 0 })
            .unwrap();
        assert_eq!(
            project.node(other).unwrap().model,
            Some(EquipmentModel::Switch2960)
        );
        assert_eq!(
            project.copper_settings(
                Endpoint {
                    node: other,
                    port: 24
                },
                true
            ),
            Some(full)
        );
        assert_eq!(
            required_features(&project),
            vec![COPPER_PORT, EQUIPMENT_MODELS]
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(archive).unwrap().project, project);
    }

    #[test]
    fn generic_l3_switch_preserves_layout_and_declares_its_required_feature() {
        use netlab_topology::{Applied, Command, EquipmentModel, Medium, Position, Profile};
        let mut project = Project::default();
        let Applied::NodeAdded(id) = project
            .apply(Command::AddModel {
                model: EquipmentModel::GenericL3Switch,
                name: "MLS1".into(),
                position: Position { x: 50, y: 30 },
            })
            .unwrap()
        else {
            panic!("expected virtual switch")
        };
        let node = project.node(id).unwrap();
        assert_eq!(node.profile, Profile::Switch);
        assert!(node.supports_svi());
        let ports = node.ports();
        assert_eq!(ports.iter().count(), 9);
        assert_eq!(ports.get(0).unwrap().name, "GigabitEthernet0/1");
        assert_eq!(ports.get(7).unwrap().name, "GigabitEthernet0/8");
        assert_eq!(node.max_copper_speed(7), Some(1000));
        assert_eq!(ports.get(8).unwrap().medium, Medium::Console);
        assert!(ports.get(9).is_none());
        assert_eq!(
            required_features(&project),
            vec![EQUIPMENT_MODELS, L3_SWITCH_MODEL]
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(archive).unwrap().project, project);
        assert!(!EquipmentModel::Switch2960.supports_svi());
        assert!(!EquipmentModel::Router4331.supports_svi());
    }

    #[test]
    fn management_policy_round_trips_without_cleartext_credentials() {
        use netlab_topology::{
            Applied, Command, Position,
            management::{Config, Login, Secret, Transport, User},
        };
        let mut project = Project::default();
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Managed router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router")
        };
        let mut cfg = Config {
            transport: Transport::Both,
            domain: Some("example.lab".into()),
            ssh_keys: true,
            ..Default::default()
        };
        cfg.vty.login = Login::Local;
        cfg.enable_password = Secret::from_password("test-enable-only");
        cfg.edit_vty(
            netlab_topology::management::LineKind::VtyRange { first: 5, last: 15 },
            |policy| {
                policy.line.login = Login::Password;
                policy.line.password = None;
                policy.access_class = Some("10".into());
            },
        );
        cfg.users.insert(
            "lab-admin".into(),
            User {
                privilege: 15,
                password: Secret::from_password("test-only-passphrase").unwrap(),
            },
        );
        project.set_running_management(id, cfg.clone()).unwrap();
        project.copy_running_to_startup(id).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|key| key == DEVICE_MANAGEMENT)
        );
        assert!(
            required_features(&project)
                .iter()
                .any(|key| key == DEVICE_MANAGEMENT_LINES)
        );
        let serialized = serde_json::to_string(&project.configuration_snapshot()).unwrap();
        assert!(!serialized.contains("test-only-passphrase"));
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let restored = read_from(archive).unwrap().project;
        assert_eq!(restored.management(id, false), Some(&cfg));
        assert_eq!(restored.management(id, true), Some(&cfg));
        assert!(
            restored.management(id, false).unwrap().users["lab-admin"]
                .password
                .matches("test-only-passphrase")
        );
    }

    #[test]
    fn switch_interfaces_persist_on_routing_and_management_switches_only() {
        use netlab_topology::{Applied, Command, EquipmentModel, HostIpv4, Position, svi, vlan};
        let mut project = Project::default();
        let mut add = |model, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::AddModel {
                    model,
                    name: name.into(),
                    position: Position { x: 50, y: 30 },
                })
                .unwrap()
            else {
                panic!("expected virtual device");
            };
            id
        };
        let id = add(EquipmentModel::GenericL3Switch, "MLS1");
        let l2 = add(EquipmentModel::Switch2960, "SW1");
        let router = add(EquipmentModel::Router4331, "R1");
        let entry = svi::Interface {
            vlan: vlan::Id::new(50).unwrap(),
            ipv4: HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap(),
            enabled: true,
        };
        let cfg = svi::Config::try_from(vec![entry]).unwrap();
        assert!(!project.node(l2).unwrap().supports_svi());
        assert!(project.node(l2).unwrap().supports_management_svi());
        project
            .set_running_switch_interfaces(l2, cfg.clone())
            .unwrap();
        project.copy_running_to_startup(l2).unwrap();
        assert!(
            project
                .set_running_switch_interfaces(router, cfg.clone())
                .is_err()
        );
        assert!(project.has_switch_interfaces());

        project
            .set_running_switch_interfaces(id, cfg.clone())
            .unwrap();
        project.copy_running_to_startup(id).unwrap();
        let disabled = svi::Config::try_from(vec![svi::Interface {
            enabled: false,
            ..entry
        }])
        .unwrap();
        project
            .set_running_switch_interfaces(id, disabled.clone())
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|key| key == SWITCH_INTERFACES)
        );
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.switch_interfaces(l2, false), Some(&cfg));
        assert_eq!(reopened.switch_interfaces(l2, true), Some(&cfg));
        assert_eq!(reopened.switch_interfaces(id, false), Some(&disabled));
        assert_eq!(reopened.switch_interfaces(id, true), Some(&cfg));
        reopened.restore_startup(id).unwrap();
        assert_eq!(reopened.switch_interfaces(id, false), Some(&cfg));
        reopened
            .set_running_switch_interfaces(id, svi::Config::default())
            .unwrap();
        assert!(reopened.has_switch_interfaces());
        reopened.copy_running_to_startup(id).unwrap();
        assert!(reopened.has_switch_interfaces());
        reopened
            .set_running_switch_interfaces(l2, svi::Config::default())
            .unwrap();
        reopened.copy_running_to_startup(l2).unwrap();
        assert!(!reopened.has_switch_interfaces());
        assert!(
            !required_features(&reopened)
                .iter()
                .any(|key| key == SWITCH_INTERFACES)
        );
    }

    #[test]
    fn copper_effects_are_opt_in_bounded_and_round_trip() {
        use netlab_topology::LinkEffects;
        let mut project = Project::from_topology(fixture());
        let id = project.links().next().unwrap().0;
        let original = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let effects = LinkEffects {
            delay_ms: 250,
            loss_per_mille: 10,
            seed: 42,
            rate_kbps: Some(20_000),
        };
        project
            .apply(Command::SetLinkEffects { link: id, effects })
            .unwrap();
        assert_eq!(required_features(&project), vec![COPPER_EFFECTS]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(archive).unwrap().project, project);
        let invalid = [
            LinkEffects {
                delay_ms: 10_001,
                ..effects
            },
            LinkEffects {
                loss_per_mille: 1001,
                ..effects
            },
            LinkEffects {
                rate_kbps: Some(0),
                ..effects
            },
            LinkEffects {
                rate_kbps: Some(1_000_001),
                ..effects
            },
            LinkEffects {
                loss_per_mille: 0,
                ..effects
            },
        ];
        for invalid in invalid {
            assert_eq!(
                project.apply(Command::SetLinkEffects {
                    link: id,
                    effects: invalid
                }),
                Err(netlab_topology::Error::InvalidLinkEffects)
            );
        }
        assert_eq!(project.links().next().unwrap().1.copper_effects, effects);
        project
            .apply(Command::SetLinkEffects {
                link: id,
                effects: LinkEffects::default(),
            })
            .unwrap();
        assert!(required_features(&project).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            original.into_inner()
        );
    }

    #[path = "load_tests.rs"]
    mod load_tests;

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
    fn host_dns_roundtrips_running_startup_and_is_not_stored_for_dhcp() {
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let initial = "198.51.100.53".parse().unwrap();
        let changed = "203.0.113.53".parse().unwrap();
        project.set_running_host_dns(client, Some(initial)).unwrap();
        assert_eq!(required_features(&project), vec![HOST_DNS]);
        project.copy_running_to_startup(client).unwrap();
        project.set_running_host_dns(client, Some(changed)).unwrap();
        assert!(
            project
                .set_running_host_dns(client, Some("127.0.0.1".parse().unwrap()))
                .is_err()
        );
        let saved = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(saved).unwrap().project;
        assert_eq!(restored.host_dns(client, false), Some(changed));
        assert_eq!(restored.host_dns(client, true), Some(initial));
        restored.restore_startup(client).unwrap();
        assert_eq!(restored.host_dns(client, false), Some(initial));
        restored.set_running_dhcp_client(client, true).unwrap();
        assert_eq!(restored.host_dns(client, false), None);
        assert!(
            restored
                .set_running_host_dns(client, Some(changed))
                .is_err()
        );
        let archive = write_to(Cursor::new(Vec::new()), &restored).unwrap();
        let restored = read_from(archive).unwrap().project;
        assert!(restored.dhcp_client(client, false));
        assert_eq!(restored.host_dns(client, false), None);
        assert_eq!(restored.host_dns(client, true), Some(initial));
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
    fn dhcp_reservations_round_trip_as_optional_running_or_startup_data() {
        use netlab_topology::{DhcpPool, DhcpReservation};
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Reservations".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("missing server")
        };
        let endpoint = Endpoint {
            node: server,
            port: 0,
        };
        let ip = |last| std::net::Ipv4Addr::new(192, 0, 2, last);
        let legacy = DhcpPool::new(ip(20), 24, 5, Some(ip(1)), None, &[]).unwrap();
        project
            .set_running_dhcp_pool(endpoint, Some(legacy.clone()))
            .unwrap();
        let baseline = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(
            read_from(Cursor::new(baseline.get_ref())).unwrap().project,
            project
        );
        let configured = legacy
            .clone()
            .with_reservations(&[
                DhcpReservation {
                    client_mac: [2, 0, 0, 0, 0, 3],
                    address: ip(21),
                },
                DhcpReservation {
                    client_mac: [2, 0, 0, 0, 0, 1],
                    address: ip(20),
                },
            ])
            .unwrap();
        project
            .set_running_dhcp_pool(endpoint, Some(configured.clone()))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|f| f == DHCP_RESERVATIONS)
        );
        assert_eq!(
            read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
                .unwrap()
                .project,
            project
        );
        project
            .set_running_dhcp_pool(
                endpoint,
                Some(configured.clone().with_reservations(&[]).unwrap()),
            )
            .unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .get_ref(),
            baseline.get_ref()
        );
        project
            .set_running_dhcp_pool(endpoint, Some(configured.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_dhcp_pool(endpoint, Some(legacy.clone()))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|f| f == DHCP_RESERVATIONS)
        );
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened.dhcp_pool(endpoint, false), Some(&legacy));
        assert_eq!(reopened.dhcp_pool(endpoint, true), Some(&configured));
        reopened.restore_startup(server).unwrap();
        assert_eq!(reopened.dhcp_pool(endpoint, false), Some(&configured));
    }

    #[test]
    fn dhcp_option_150_is_validated_optional_and_restorable() {
        use netlab_topology::{DhcpPool, HostIpv4, RouterDhcp, RouterSubnet};
        let mut project = Project::from_topology(fixture());
        let ip = |n| std::net::Ipv4Addr::new(192, 0, 2, n);
        let add = |project: &mut Project, profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 30, y: 30 },
                })
                .unwrap()
            else {
                panic!("missing node")
            };
            Endpoint { node, port: 0 }
        };
        let server = add(&mut project, Profile::Server, "Server");
        let router = add(&mut project, Profile::Router, "Router");
        let legacy = DhcpPool::new(ip(20), 24, 5, Some(ip(1)), None, &[]).unwrap();
        project
            .set_running_dhcp_pool(server, Some(legacy.clone()))
            .unwrap();
        project
            .set_running_interface_ipv4(router, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        let mut named = RouterDhcp::default();
        let subnet = RouterSubnet {
            network: ip(0),
            prefix: 24,
            gateway: Some(ip(1)),
            dns: None,
            tftp_server: None,
        };
        named.set_pool("Voice", subnet).unwrap();
        project
            .set_running_router_dhcp(router.node, named.clone())
            .unwrap();
        let baseline = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert!(!project.has_dhcp_option_150());
        for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"] {
            let address = Some(bad.parse().unwrap());
            assert!(legacy.clone().with_tftp_server(address).is_err());
            assert!(
                named
                    .set_pool(
                        "Voice",
                        RouterSubnet {
                            tftp_server: address,
                            ..subnet
                        }
                    )
                    .is_err()
            );
            assert_eq!(named.subnet("Voice"), Some(subnet));
        }
        let configured = legacy
            .clone()
            .with_tftp_server(Some(ip(7)))
            .unwrap()
            .with_reservations(&[])
            .unwrap();
        project
            .set_running_dhcp_pool(server, Some(configured.clone()))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == DHCP_OPTION_150)
        );
        project
            .set_running_dhcp_pool(
                server,
                Some(configured.clone().with_tftp_server(None).unwrap()),
            )
            .unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project).unwrap(),
            baseline
        );
        project
            .set_running_dhcp_pool(server, Some(configured))
            .unwrap();
        project.copy_running_to_startup(server.node).unwrap();
        project.set_running_dhcp_pool(server, Some(legacy)).unwrap();
        named
            .set_pool(
                "Voice",
                RouterSubnet {
                    tftp_server: Some(ip(8)),
                    ..subnet
                },
            )
            .unwrap();
        project
            .set_running_router_dhcp(router.node, named.clone())
            .unwrap();
        project.copy_running_to_startup(router.node).unwrap();
        named.set_pool("Voice", subnet).unwrap();
        project.set_running_router_dhcp(router.node, named).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|feature| feature == DHCP_OPTION_150)
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        for (endpoint, expected) in [(server, ip(7)), (router, ip(8))] {
            assert_eq!(
                reopened
                    .effective_dhcp_pool(endpoint, false)
                    .unwrap()
                    .tftp_server(),
                None
            );
            reopened.restore_startup(endpoint.node).unwrap();
            assert_eq!(
                reopened
                    .effective_dhcp_pool(endpoint, false)
                    .unwrap()
                    .tftp_server(),
                Some(expected)
            );
        }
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
                    tftp_server: None,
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
    fn named_dhcp_reservations_are_opt_in_and_restore_from_startup() {
        use netlab_topology::{DhcpReservation, HostIpv4, RouterDhcp, RouterSubnet};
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
        let ip = |last| std::net::Ipv4Addr::new(192, 0, 2, last);
        let end = Endpoint {
            node: router,
            port: 0,
        };
        project
            .set_running_interface_ipv4(end, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        let mut model = RouterDhcp::default();
        model
            .set_pool(
                "LAB",
                RouterSubnet {
                    network: ip(0),
                    prefix: 24,
                    gateway: Some(ip(1)),
                    dns: None,
                    tftp_server: None,
                },
            )
            .unwrap();
        project
            .set_running_router_dhcp(router, model.clone())
            .unwrap();
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let binding = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 9],
            address: ip(2),
        };
        model.set_reservations("lab", &[binding]).unwrap();
        project
            .set_running_router_dhcp(router, model.clone())
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|f| f == DHCP_RESERVATIONS)
        );
        assert_eq!(
            read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
                .unwrap()
                .project,
            project
        );
        model.set_reservations("lab", &[]).unwrap();
        project
            .set_running_router_dhcp(router, model.clone())
            .unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            baseline
        );
        let mut saved = model.clone();
        saved.set_reservations("lab", &[binding]).unwrap();
        project.set_running_router_dhcp(router, saved).unwrap();
        project.copy_running_to_startup(router).unwrap();
        project.set_running_router_dhcp(router, model).unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|f| f == DHCP_RESERVATIONS)
        );
        let mut restored = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        let running = restored.effective_dhcp_pool(end, false).unwrap();
        assert_eq!(running.offers().next(), Some(ip(2)));
        restored.restore_startup(router).unwrap();
        let running = restored.effective_dhcp_pool(end, false).unwrap();
        assert_eq!(running.reserved_address(binding.client_mac), Some(ip(2)));
        assert_eq!(running.offers().next(), Some(ip(3)));
    }

    #[test]
    fn router_dhcp_rejects_malformed_serialized_reservations() {
        use netlab_topology::RouterDhcp;
        let binding = serde_json::json!({"client_mac":[2,0,0,0,0,1],"address":"192.0.2.10"});
        for entries in [
            serde_json::json!([["missing", [binding.clone()]]]),
            serde_json::json!([["lab", [binding.clone()]], ["LAB", [binding.clone()]]]),
            serde_json::json!([["lab", []]]),
            serde_json::json!([["lab", [binding.clone(), binding.clone()]]]),
            serde_json::json!([["lab",[{"client_mac":[2,0,0,0,0,1],"address":"192.0.2.3"}]]]),
        ] {
            let router = serde_json::json!({
                "pools":[["lab",{"network":"192.0.2.0","prefix":24,"gateway":"192.0.2.1","dns":null}]],
                "exclusions":[["192.0.2.2","192.0.2.9"]],
                "reservations":entries
            });
            assert!(serde_json::from_value::<RouterDhcp>(router).is_err());
        }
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
    fn ripv1_requires_its_feature_in_either_configuration_lane() {
        use netlab_topology::rip::{Config, Version};
        let legacy =
            serde_json::from_str::<Config>(r#"{"networks":[],"passive_ports":[]}"#).unwrap();
        assert_eq!(legacy.version(), Version::V2);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("version")
                .is_none()
        );
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "RIP".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let v1 = Config::with_version(Version::V1, vec![], vec![]).unwrap();
        project
            .set_running_rip_config(router, Some(v1.clone()))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_rip_config(router, Some(legacy.clone()))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|item| item == RIPV1_CONFIG)
        );
        assert_eq!(
            project,
            read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
                .unwrap()
                .project
        );
        assert_eq!(project.rip_config(router, false), Some(&legacy));
        project.restore_startup(router).unwrap();
        assert_eq!(project.rip_config(router, false), Some(&v1));
        project
            .set_running_rip_config(router, Some(legacy))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        assert!(
            !required_features(&project)
                .iter()
                .any(|item| item == RIPV1_CONFIG)
        );
    }

    #[test]
    fn ripng_modes_round_trip_independent_of_ipv4_and_startup() {
        use netlab_topology::{Medium, ripng::Mode};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap();
        let pc = Endpoint {
            node: client.0,
            port: 0,
        };
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "RIPng".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let device = project.node(router).unwrap();
        let (port, _) = device
            .ports()
            .iter()
            .find(|(_, port)| port.medium == Medium::Copper)
            .unwrap();
        let end = Endpoint { node: router, port };
        assert!(
            project
                .set_running_ripng_mode(pc, Some(Mode::Active))
                .is_err()
        );
        let invalid = Endpoint {
            node: router,
            port: u16::MAX,
        };
        assert!(
            project
                .set_running_ripng_mode(invalid, Some(Mode::Active))
                .is_err()
        );
        assert!(
            !required_features(&project)
                .iter()
                .any(|item| item == RIPNG_CONFIG)
        );
        project
            .set_running_ripng_mode(end, Some(Mode::Passive))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_ripng_mode(end, Some(Mode::Active))
            .unwrap();
        assert_eq!(project.rip_config(router, false), None);
        let mut restored = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(project, restored);
        assert_eq!(restored.ripng_mode(end, false), Some(Mode::Active));
        assert_eq!(restored.ripng_mode(end, true), Some(Mode::Passive));
        restored.set_running_ripng_mode(end, None).unwrap();
        assert!(
            required_features(&restored)
                .iter()
                .any(|item| item == RIPNG_CONFIG)
        );
        restored.restore_startup(router).unwrap();
        assert_eq!(restored.ripng_mode(end, false), Some(Mode::Passive));
        restored.set_running_ripng_mode(end, None).unwrap();
        restored.copy_running_to_startup(router).unwrap();
        assert!(
            !required_features(&restored)
                .iter()
                .any(|item| item == RIPNG_CONFIG)
        );
    }

    #[test]
    fn dhcp_relay_archive_is_opt_in_and_disables_unusable_settings() {
        use netlab_topology::{HostIpv4, Medium, dhcp_relay::Relay};
        let address = |text: &str| text.parse().unwrap();
        let archive = |p: &Project| write_to(Cursor::new(Vec::new()), p).unwrap().into_inner();
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let endpoint = Endpoint {
            node: client,
            port: 0,
        };
        let mut add = |name: &str, profile| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let ingress = add("Relay", Profile::Router);
        let stub = add("Client network", Profile::Switch);
        project
            .apply(Command::Connect {
                a: ingress,
                b: stub,
                cable: None,
            })
            .unwrap();
        let serial = Endpoint {
            port: project
                .node(ingress.node)
                .unwrap()
                .ports()
                .iter()
                .find(|(_, port)| port.medium == Medium::Serial)
                .unwrap()
                .0,
            ..ingress
        };
        let inactive = archive(&project);
        let baseline = required_features(&project);
        assert_eq!(
            archive(&read_from(Cursor::new(&inactive)).unwrap().project),
            inactive
        );
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "224.1.1.1",
            "169.254.1.2",
            "255.255.255.255",
        ] {
            assert!(Relay::new(address(bad)).is_none());
        }
        let backup = Relay::new(address("198.51.100.10")).unwrap();
        let primary = Relay::new(address("203.0.113.10")).unwrap();
        for wrong in [
            endpoint,
            stub,
            serial,
            Endpoint {
                port: 65535,
                ..ingress
            },
        ] {
            assert!(
                project
                    .set_running_dhcp_relay(wrong, Some(primary))
                    .is_err()
            );
        }
        project
            .set_running_dhcp_relay(ingress, Some(backup))
            .unwrap();
        assert_eq!(project.active_dhcp_relay(ingress), None);
        let host = HostIpv4::new(address("192.0.2.1"), 24).unwrap();
        project
            .set_running_interface_ipv4(ingress, Some(host))
            .unwrap();
        let same_subnet = Relay::new(address("192.0.2.10")).unwrap();
        assert!(
            project
                .set_running_dhcp_relay(ingress, Some(same_subnet))
                .is_err()
        );
        project.copy_running_to_startup(ingress.node).unwrap();
        project
            .set_running_dhcp_relay(ingress, Some(primary))
            .unwrap();
        assert_eq!(project.active_dhcp_relay(ingress), Some((host, primary)));
        project.set_running_port(ingress, false).unwrap();
        assert_eq!(project.active_dhcp_relay(ingress), None);
        project.set_running_port(ingress, true).unwrap();
        project
            .set_running_interface_ipv4(ingress, HostIpv4::new(address("203.0.113.1"), 24).ok())
            .unwrap();
        assert_eq!(project.active_dhcp_relay(ingress), None);
        assert_eq!(project.dhcp_relay(ingress, false), Some(primary));
        assert_eq!(project.dhcp_relay(ingress, true), Some(backup));
        let with_relay = required_features(&project);
        assert!(with_relay.contains(&DHCP_RELAY.into()));
        let mut restored = read_from(Cursor::new(archive(&project))).unwrap().project;
        assert_eq!(restored, project);
        let json = serde_json::to_string(&project.configuration_snapshot()).unwrap();
        for bad in [
            json.replacen("\"dhcp_relay\":{\"0\"", "\"dhcp_relay\":{\"65535\"", 1),
            json.replacen("203.0.113.10", "224.0.0.5", 1),
        ] {
            assert_ne!(bad, json);
            assert!(
                serde_json::from_str(&bad)
                    .map_or(true, |s| project.clone().with_configuration(s).is_err())
            );
        }
        restored.restore_startup(ingress.node).unwrap();
        assert_eq!(restored.active_dhcp_relay(ingress), Some((host, backup)));
        restored.set_running_dhcp_relay(ingress, None).unwrap();
        assert_eq!(required_features(&restored), with_relay);
        restored.set_running_interface_ipv4(ingress, None).unwrap();
        restored.copy_running_to_startup(ingress.node).unwrap();
        assert_eq!(required_features(&restored), baseline);
        assert_eq!(archive(&restored), inactive);
    }

    #[test]
    fn hsrp_archive_preserves_disabled_groups_and_validates_ports() {
        use netlab_topology::{HostIpv4, Medium, hsrp::Interface};
        let address = |text: &str| text.parse().unwrap();
        let archive = |p: &Project| write_to(Cursor::new(Vec::new()), p).unwrap().into_inner();
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "HSRP".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let lan = Endpoint {
            node: router,
            port: 0,
        };
        let serial = Endpoint {
            node: router,
            port: project
                .node(router)
                .unwrap()
                .ports()
                .iter()
                .find(|(_, port)| port.medium == Medium::Serial)
                .unwrap()
                .0,
        };
        let pc = Endpoint {
            node: client,
            port: 0,
        };
        let backup = Interface::new(0, address("192.0.2.1"), 100, false).unwrap();
        let primary = Interface::new(0, backup.virtual_ip(), 120, true).unwrap();
        assert_eq!(backup.virtual_ip(), address("192.0.2.1"));
        assert!(
            project
                .set_running_hsrp_interface(lan, Some(primary))
                .is_err()
        );
        let Applied::NodeAdded(peer) = project
            .apply(Command::Add {
                profile: Profile::Computer,
                name: "LAN PC".into(),
                position: Position { x: 160, y: 0 },
            })
            .unwrap()
        else {
            panic!("PC required")
        };
        project
            .apply(Command::Connect {
                a: lan,
                b: Endpoint {
                    node: peer,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        let local = HostIpv4::new(address("192.0.2.2"), 24).unwrap();
        project
            .set_running_interface_ipv4(lan, Some(local))
            .unwrap();
        let legacy = archive(&project);
        let baseline = required_features(&project);
        let mut with_hsrp = baseline.clone();
        with_hsrp.push(HSRP_CONFIG.to_owned());
        with_hsrp.sort_unstable();
        for at in [pc, serial, Endpoint { port: 65535, ..lan }] {
            assert!(
                project
                    .set_running_hsrp_interface(at, Some(primary))
                    .is_err()
            );
        }
        for vip in ["192.0.2.0", "192.0.2.2", "192.0.2.255", "198.51.100.1"] {
            let invalid = Interface::new(255, address(vip), 0, true).unwrap();
            assert!(
                project
                    .set_running_hsrp_interface(lan, Some(invalid))
                    .is_err()
            );
        }
        for vip in [
            "0.0.0.0",
            "224.0.0.2",
            "255.255.255.255",
            "169.254.1.1",
            "127.0.0.1",
        ] {
            assert!(Interface::new(0, address(vip), 100, false).is_none());
        }
        assert_eq!(archive(&project), legacy);
        project
            .set_running_hsrp_interface(lan, Some(backup))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_hsrp_interface(lan, Some(primary))
            .unwrap();
        assert_eq!(required_features(&project), with_hsrp);
        assert_eq!(project.active_hsrp_interface(lan), Some((local, primary)));
        project.set_running_port(lan, false).unwrap();
        assert_eq!(project.active_hsrp_interface(lan), None);
        project.set_running_port(lan, true).unwrap();
        assert_eq!(project.active_hsrp_interface(lan), Some((local, primary)));
        project.set_running_interface_ipv4(lan, None).unwrap();
        assert_eq!(project.hsrp_interface(lan, false), Some(primary));
        assert_eq!(project.active_hsrp_interface(lan), None);
        let mut reopened = read_from(Cursor::new(archive(&project))).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.hsrp_interface(lan, true), Some(backup));
        assert_eq!(reopened.active_hsrp_interface(lan), None);

        let saved = serde_json::to_string(&project.configuration_snapshot()).unwrap();
        for bad in [
            saved.replacen("\"0\":{\"group\":0", "\"65535\":{\"group\":0", 1),
            saved.replacen("192.0.2.1", "224.0.0.2", 1),
        ] {
            assert_ne!(saved, bad);
            assert!(
                serde_json::from_str(&bad)
                    .map_or(true, |s| project.clone().with_configuration(s).is_err())
            );
        }
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.interface_ipv4(lan, false), Some(local));
        assert_eq!(reopened.hsrp_interface(lan, false), Some(backup));
        reopened.set_running_hsrp_interface(lan, None).unwrap();
        assert_eq!(required_features(&reopened), with_hsrp);
        reopened.copy_running_to_startup(router).unwrap();
        assert_eq!(required_features(&reopened), baseline);
    }

    #[test]
    fn eigrp_archive_preserves_disjoint_running_and_startup_and_rejects_bad_ports() {
        use netlab_topology::{
            Medium,
            eigrp::{Interface, Mode},
        };
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "EIGRP".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let port = |port| Endpoint { node: router, port };
        let serial = project
            .node(router)
            .unwrap()
            .ports()
            .iter()
            .find(|(_, p)| p.medium == Medium::Serial)
            .unwrap()
            .0;
        let first = Interface {
            asn: 7.try_into().unwrap(),
            mode: Mode::Active,
            bandwidth_kbps: 100_000.try_into().unwrap(),
            delay_tens_us: 10.try_into().unwrap(),
        };
        let second = Interface {
            mode: Mode::Passive,
            ..first
        };
        let other_as = Interface {
            asn: 8.try_into().unwrap(),
            ..first
        };

        let archive = |p: &Project| write_to(Cursor::new(Vec::new()), p).unwrap().into_inner();
        let legacy = archive(&project);
        assert!(required_features(&project).is_empty());
        for invalid in [
            Endpoint {
                node: client,
                port: 0,
            },
            port(serial),
            port(u16::MAX),
        ] {
            assert!(
                project
                    .set_running_eigrp_interface(invalid, Some(first))
                    .is_err()
            );
        }
        assert_eq!(archive(&project), legacy);
        project
            .set_running_eigrp_interface(port(0), Some(other_as))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_eigrp_interface(port(0), Some(first))
            .unwrap();
        assert!(
            project
                .set_running_eigrp_interface(port(1), Some(other_as))
                .is_err()
        );
        assert_eq!(project.eigrp_interface(port(1), false), None);
        project
            .set_running_eigrp_interface(port(1), Some(second))
            .unwrap();
        assert_eq!(required_features(&project), [EIGRP_CONFIG]);
        let mut reopened = read_from(Cursor::new(archive(&project))).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.eigrp_interface(port(0), false), Some(first));
        assert_eq!(reopened.eigrp_interface(port(1), false), Some(second));
        assert_eq!(reopened.eigrp_interface(port(0), true), Some(other_as));
        assert_eq!(reopened.eigrp_interface(port(1), true), None);
        // Reject corrupt configurations independently of the editor and archive manifest.
        let saved = serde_json::to_string(&project.configuration_snapshot()).unwrap();
        let different_as = saved.replacen("\"1\":{\"asn\":7", "\"1\":{\"asn\":9", 1);
        assert_ne!(saved, different_as);
        let invalid = serde_json::from_str(&different_as).unwrap();
        assert!(project.clone().with_configuration(invalid).is_err());
        let wrong_port = saved.replacen("\"1\":{\"asn\":7", "\"65535\":{\"asn\":7", 1);
        let invalid = serde_json::from_str(&wrong_port).unwrap();
        assert!(project.clone().with_configuration(invalid).is_err());
        assert!(
            serde_json::from_str::<Interface>(
                r#"{"asn":7,"mode":"active","bandwidth_kbps":100000,"delay_tens_us":0}"#
            )
            .is_err()
        );
        reopened.set_running_eigrp_interface(port(0), None).unwrap();
        reopened.set_running_eigrp_interface(port(1), None).unwrap();
        assert_eq!(required_features(&reopened), [EIGRP_CONFIG]);
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.eigrp_interface(port(0), false), Some(other_as));
        reopened.set_running_eigrp_interface(port(0), None).unwrap();
        reopened.copy_running_to_startup(router).unwrap();
        assert_eq!(archive(&reopened), legacy);
    }

    #[test]
    fn ospf_settings_are_opt_in_and_keep_families_and_configuration_lanes_separate() {
        use netlab_topology::{
            Medium,
            ospf::{Interface, Mode, Version},
        };
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "OSPF".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router required")
        };
        let at = Endpoint {
            node: router,
            port: 0,
        };
        let serial = project
            .node(router)
            .unwrap()
            .ports()
            .iter()
            .find(|(_, port)| port.medium == Medium::Serial)
            .unwrap()
            .0;
        let backup = Interface {
            area: 0,
            cost: 1.try_into().unwrap(),
            mode: Mode::Active,
        };
        let v2 = Interface {
            area: 1,
            cost: 20.try_into().unwrap(),
            mode: Mode::Passive,
        };
        let v3 = Interface {
            area: u32::MAX,
            cost: 65535.try_into().unwrap(),
            mode: Mode::Active,
        };

        let legacy = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        assert_eq!(read_from(Cursor::new(&legacy)).unwrap().project, project);
        assert!(
            !required_features(&project)
                .iter()
                .any(|item| item == OSPF_CONFIG)
        );
        assert!(project.ospf_router_id(client).is_none());
        assert_eq!(
            u64::from(project.ospf_router_id(router).unwrap().get()),
            router.get()
        );
        for invalid in [
            Endpoint {
                node: client,
                port: 0,
            },
            Endpoint {
                node: router,
                port: serial,
            },
            Endpoint {
                node: router,
                port: u16::MAX,
            },
        ] {
            for family in [Version::V2, Version::V3] {
                assert!(
                    project
                        .set_running_ospf_interface(invalid, family, Some(v2))
                        .is_err()
                );
            }
        }
        project
            .set_running_ospf_interface(at, Version::V2, Some(backup))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_ospf_interface(at, Version::V2, Some(v2))
            .unwrap();
        project
            .set_running_ospf_interface(at, Version::V3, Some(v3))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|item| item == OSPF_CONFIG)
        );
        assert_eq!(project.rip_config(router, false), None);
        assert_eq!(project.ripng_mode(at, false), None);
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        for (family, running, saved) in [
            (Version::V2, Some(v2), Some(backup)),
            (Version::V3, Some(v3), None),
        ] {
            assert_eq!(reopened.ospf_interface(at, family, false), running);
            assert_eq!(reopened.ospf_interface(at, family, true), saved);
            reopened
                .set_running_ospf_interface(at, family, None)
                .unwrap();
        }
        assert!(
            required_features(&reopened)
                .iter()
                .any(|item| item == OSPF_CONFIG)
        );
        reopened.restore_startup(router).unwrap();
        assert_eq!(
            reopened.ospf_interface(at, Version::V2, false),
            Some(backup)
        );
        assert_eq!(reopened.ospf_interface(at, Version::V3, false), None);
        reopened
            .set_running_ospf_interface(at, Version::V2, None)
            .unwrap();
        reopened.copy_running_to_startup(router).unwrap();
        assert!(
            !required_features(&reopened)
                .iter()
                .any(|item| item == OSPF_CONFIG)
        );
        assert!(
            serde_json::from_str::<Interface>(r#"{"area":0,"cost":0,"mode":"active"}"#).is_err()
        );
    }

    #[test]
    fn virtual_aaa_archive_is_opt_in_and_restores_startup() {
        use netlab_topology::aaa::Config;
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Access lab".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let startup = Config {
            network_enabled: true,
            administration_enabled: false,
        };
        let running = Config {
            network_enabled: false,
            administration_enabled: true,
        };
        assert_eq!(project.aaa_config(server, false), None);
        assert_eq!(
            project.set_running_aaa_config(client, Some(startup)),
            Err(netlab_topology::Error::InvalidAaaEndpoint)
        );
        project
            .set_running_aaa_config(server, Some(startup))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_aaa_config(server, Some(running))
            .unwrap();
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(required_features(&project), vec![AAA_SETTINGS]);
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        assert_eq!(restored.aaa_config(server, false), Some(running));
        assert_eq!(restored.aaa_config(server, true), Some(startup));
        restored.set_running_aaa_config(server, None).unwrap();
        assert_eq!(required_features(&restored), vec![AAA_SETTINGS]);
        restored.restore_startup(server).unwrap();
        assert_eq!(restored.aaa_config(server, false), Some(startup));
        restored.set_running_aaa_config(server, None).unwrap();
        restored.copy_running_to_startup(server).unwrap();
        assert!(required_features(&restored).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &restored)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn dedicated_ip_phone_preserves_both_physical_ports_and_declares_its_capability() {
        let mut p = Project::from_topology(fixture());
        assert!(required_features(&p).is_empty());
        let Applied::NodeAdded(id) = p
            .apply(Command::AddModel {
                model: netlab_topology::EquipmentModel::IpPhone,
                name: "Office IP phone".into(),
                position: Position { x: 20, y: 20 },
            })
            .unwrap()
        else {
            panic!("expected phone");
        };
        assert_eq!(required_features(&p), [EQUIPMENT_MODELS, IP_PHONE_MODEL]);
        let bytes = write_to(Cursor::new(Vec::new()), &p).unwrap().into_inner();
        let reopened = read_from(Cursor::new(bytes)).unwrap().project;
        assert_eq!(reopened, p);
        assert_eq!(
            reopened.node(id).unwrap().model,
            Some(netlab_topology::EquipmentModel::IpPhone)
        );
        assert_eq!(reopened.node(id).unwrap().port(0).unwrap().name, "Switch");
        assert_eq!(reopened.node(id).unwrap().port(1).unwrap().name, "PC");
    }

    #[test]
    fn simultaneous_voice_and_radio_require_all_three_features() {
        use netlab_topology::{voip, wireless};
        let mut project = Project::from_topology(fixture());
        let node = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let bytes = |project: &Project| {
            write_to(Cursor::new(Vec::new()), project)
                .unwrap()
                .into_inner()
        };
        let baseline = bytes(&project);
        project
            .set_running_voip(
                node,
                Some(voip::Config::Phone {
                    controller: voip::ControllerAddress::new("192.0.2.1".parse().unwrap()).unwrap(),
                    extension: voip::Extension::new("009").unwrap(),
                    lesson: voip::Lesson::Sip,
                }),
            )
            .unwrap();
        project
            .set_running_wireless(
                node,
                Some(wireless::Config {
                    network: wireless::NetworkName::new("Classroom").unwrap(),
                    role: wireless::Role::Client,
                    lesson: wireless::Lesson::Open,
                    passphrase: None,
                    ipv4: Some(wireless::Ipv4::new("198.51.100.11".parse().unwrap(), 24).unwrap()),
                }),
            )
            .unwrap();
        assert_eq!(
            required_features(&project),
            [VIRTUAL_VOICE, VIRTUAL_WIRELESS, VIRTUAL_WIRELESS_IPV4]
        );
        let mut fresh = read_from(Cursor::new(bytes(&project))).unwrap().project;
        assert_eq!(fresh, project);
        fresh.set_running_voip(node, None).unwrap();
        assert_eq!(
            required_features(&fresh),
            [VIRTUAL_WIRELESS, VIRTUAL_WIRELESS_IPV4]
        );
        fresh.set_running_wireless(node, None).unwrap();
        assert_eq!(baseline, bytes(&fresh));
    }

    #[test]
    fn virtual_voice_round_trips_intent_without_registration_or_calls() {
        use netlab_topology::voip::{Config, ControllerAddress, Extension, Lesson};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Voice controller".into(),
                position: Position { x: 40, y: 50 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        for invalid in ["9", "1234567", "11-22", "+201", " 22", "２２"] {
            assert!(Extension::new(invalid).is_none());
        }
        for invalid in [
            r#"{"role":"Phone","controller":"127.0.0.1","extension":"0020","lesson":"Sip"}"#,
            r#"{"role":"Phone","controller":"192.0.2.1","extension":"12-3","lesson":"Sip"}"#,
            r#"{"role":"Controller","lesson":"Sip","registered":["20"]}"#,
            r#"{"role":"Controller","lesson":"Sip","external_server":"example.test"}"#,
        ] {
            assert!(serde_json::from_str::<Config>(invalid).is_err());
        }
        let control = Config::Controller {
            lesson: Lesson::Sip,
        };
        let phone = Config::Phone {
            controller: ControllerAddress::new("192.0.2.1".parse().unwrap()).unwrap(),
            extension: Extension::new("0020").unwrap(),
            lesson: Lesson::Sip,
        };
        assert!(
            project
                .set_running_voip(client, Some(control.clone()))
                .is_err()
        );
        assert!(
            project
                .set_running_voip(router, Some(phone.clone()))
                .is_err()
        );
        project
            .set_running_voip(router, Some(control.clone()))
            .unwrap();
        project
            .set_running_voip(client, Some(phone.clone()))
            .unwrap();
        project.copy_running_to_startup(client).unwrap();
        project.set_running_voip(client, None).unwrap();
        assert_eq!(required_features(&project), [VIRTUAL_VOICE]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut cold = read_from(Cursor::new(archive.into_inner()))
            .unwrap()
            .project;
        assert_eq!(cold, project);
        assert_eq!(cold.voip(router, false), Some(&control));
        assert_eq!(cold.voip(client, false), None);
        assert_eq!(cold.voip(client, true), Some(&phone));
        cold.restore_startup(client).unwrap();
        assert_eq!(cold.voip(client, false), Some(&phone));
        cold.set_running_voip(client, None).unwrap();
        cold.copy_running_to_startup(client).unwrap();
        cold.set_running_voip(router, None).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &cold)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn wireless_lesson_roles_and_snapshots_round_trip_without_secrets() {
        use netlab_topology::wireless::{Config, Lesson, NetworkName, Role};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(ap) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Access point lab".into(),
                position: Position { x: 250, y: 260 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let network = NetworkName::new("Учебная сеть").unwrap();
        assert_eq!(network.as_str(), "Учебная сеть");
        assert!(NetworkName::new(&"X".repeat(32)).is_some());
        assert!(NetworkName::new(&"я".repeat(16)).is_some());
        for invalid in ["", " ", "line\nbreak", &"я".repeat(17)] {
            assert!(NetworkName::new(invalid).is_none());
        }
        for invalid in [
            r#"{"role":"Client","network":"lab","lesson":"Wpa3","password":"example"}"#,
            r#"{"role":"AccessPoint","network":"lab","lesson":"Open","device":"en0"}"#,
            r#"{"role":"Client","network":"lab","lesson":2}"#,
            r#"{"role":"Client","network":" ","lesson":"Open"}"#,
        ] {
            assert!(serde_json::from_str::<Config>(invalid).is_err());
        }
        let ap_settings = Config {
            role: Role::AccessPoint,
            network: network.clone(),
            lesson: Lesson::Wpa2,
            passphrase: None,
            ipv4: None,
        };
        let client_settings = Config {
            role: Role::Client,
            network,
            lesson: Lesson::Wpa2,
            passphrase: None,
            ipv4: None,
        };
        assert!(
            project
                .set_running_wireless(ap, Some(client_settings.clone()))
                .is_err()
        );
        assert!(
            project
                .set_running_wireless(client, Some(ap_settings.clone()))
                .is_err()
        );
        project
            .set_running_wireless(ap, Some(ap_settings.clone()))
            .unwrap();
        project.copy_running_to_startup(ap).unwrap();
        project.set_running_wireless(ap, None).unwrap();
        project
            .set_running_wireless(client, Some(client_settings.clone()))
            .unwrap();
        assert_eq!(required_features(&project), [VIRTUAL_WIRELESS]);
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.wireless(ap, false), None);
        assert_eq!(reopened.wireless(ap, true), Some(&ap_settings));
        assert_eq!(reopened.wireless(client, false), Some(&client_settings));
        reopened.restore_startup(ap).unwrap();
        assert_eq!(reopened.wireless(ap, false), Some(&ap_settings));
        reopened.set_running_wireless(ap, None).unwrap();
        reopened.copy_running_to_startup(ap).unwrap();
        reopened.set_running_wireless(client, None).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &reopened)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn wireless_ipv4_requires_its_own_capability_and_preserves_wired_addresses() {
        use netlab_topology::{
            HostIpv4,
            wireless::{Config, Ipv4, Lesson, NetworkName, Role},
        };
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let wired = HostIpv4::new("198.51.100.21".parse().unwrap(), 24).unwrap();
        project.set_running_host_ipv4(client, Some(wired)).unwrap();
        let wireless = Ipv4::new("192.0.2.11".parse().unwrap(), 24).unwrap();
        assert!(wireless.contains("192.0.2.12".parse().unwrap()));
        assert!(!wireless.contains("192.0.3.12".parse().unwrap()));
        for (ip, prefix) in [
            ("192.0.2.11", 33),
            ("127.0.0.1", 24),
            ("192.0.2.0", 24),
            ("192.0.2.255", 24),
        ] {
            assert!(Ipv4::new(ip.parse().unwrap(), prefix).is_err());
            let serialized = format!(r#"{{"address":"{ip}","prefix":{prefix}}}"#);
            assert!(serde_json::from_str::<Ipv4>(&serialized).is_err());
        }
        assert!(Ipv4::new("192.0.2.0".parse().unwrap(), 31).is_ok());
        let mut settings = Config {
            role: Role::Client,
            network: NetworkName::new("classroom").unwrap(),
            lesson: Lesson::Open,
            passphrase: None,
            ipv4: Some(wireless),
        };
        project
            .set_running_wireless(client, Some(settings.clone()))
            .unwrap();
        project.copy_running_to_startup(client).unwrap();
        settings.ipv4 = None;
        project
            .set_running_wireless(client, Some(settings))
            .unwrap();
        assert!(
            required_features(&project)
                .iter()
                .any(|v| v == VIRTUAL_WIRELESS_IPV4)
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(Cursor::new(archive.into_inner()))
            .unwrap()
            .project;
        assert_eq!(reopened.wireless(client, false).unwrap().ipv4, None);
        assert_eq!(
            reopened.wireless(client, true).unwrap().ipv4,
            Some(wireless)
        );
        reopened.restore_startup(client).unwrap();
        assert_eq!(reopened.host_ipv4(client, false), Some(wired));
        assert_eq!(
            reopened.wireless(client, false).unwrap().ipv4,
            Some(wireless)
        );
        reopened.set_running_wireless(client, None).unwrap();
        reopened.copy_running_to_startup(client).unwrap();
        assert!(
            !required_features(&reopened)
                .iter()
                .any(|v| v == VIRTUAL_WIRELESS_IPV4)
        );
    }

    #[test]
    fn virtual_console_is_opt_in_and_round_trips_only_policy_values() {
        use netlab_topology::remote_console::{Config, Profile as Mode};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(router) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Console lab".into(),
                position: Position { x: 40, y: 40 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        assert!(Config::new(0, Mode::SshExercise, 4).is_none());
        assert!(Config::new(0, Mode::SshExercise, 301).is_none());
        assert!(serde_json::from_str::<Config>(
            r#"{"interface":0,"profile":"SshExercise","idle_seconds":60,"credentials":"example"}"#
        ).is_err());
        let startup = Config::new(0, Mode::SshExercise, 60).unwrap();
        let running = Config::new(1, Mode::TelnetExercise, 5).unwrap();
        assert!(
            project
                .set_running_remote_console(client, Some(startup))
                .is_err()
        );
        assert!(
            project
                .set_running_remote_console(router, Config::new(99, Mode::SshExercise, 60))
                .is_err()
        );
        project
            .set_running_remote_console(router, Some(startup))
            .unwrap();
        project.copy_running_to_startup(router).unwrap();
        project
            .set_running_remote_console(router, Some(running))
            .unwrap();
        assert_eq!(required_features(&project), [VIRTUAL_CONSOLE]);
        let mut reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        assert_eq!(reopened.remote_console(router, false), Some(running));
        assert_eq!(reopened.remote_console(router, true), Some(startup));
        reopened.restore_startup(router).unwrap();
        assert_eq!(reopened.remote_console(router, false), Some(startup));
        reopened.set_running_remote_console(router, None).unwrap();
        reopened.copy_running_to_startup(router).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &reopened)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn virtual_aaa_config_rejects_external_endpoint_accounts_and_missing_flags() {
        use netlab_topology::aaa::Config;
        for data in [
            serde_json::json!({"network_enabled":true, "administration_enabled":true, "secret":"literal"}),
            serde_json::json!({"network_enabled":true, "administration_enabled":true, "endpoint":"localhost"}),
            serde_json::json!({"network_enabled":true, "administration_enabled":true, "accounts":[]}),
            serde_json::json!({"network_enabled":"yes", "administration_enabled": true}),
            serde_json::json!({"network_enabled":true}),
        ] {
            assert!(serde_json::from_value::<Config>(data).is_err());
        }
    }

    #[test]
    fn virtual_snmp_archive_is_opt_in_and_restores_startup() {
        use netlab_topology::snmp::Config;
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Monitor agent".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let startup = Config { enabled: true };
        let running = Config { enabled: false };
        assert_eq!(project.snmp_config(server, false), None);
        assert_eq!(
            project.set_running_snmp_config(client, Some(startup)),
            Err(netlab_topology::Error::InvalidSnmpEndpoint)
        );
        project
            .set_running_snmp_config(server, Some(startup))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_snmp_config(server, Some(running))
            .unwrap();
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(required_features(&project), vec![SNMP_SETTINGS]);
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        assert_eq!(restored.snmp_config(server, false), Some(running));
        assert_eq!(restored.snmp_config(server, true), Some(startup));
        restored.set_running_snmp_config(server, None).unwrap();
        assert_eq!(required_features(&restored), vec![SNMP_SETTINGS]);
        restored.restore_startup(server).unwrap();
        assert_eq!(restored.snmp_config(server, false), Some(startup));
        restored.set_running_snmp_config(server, None).unwrap();
        restored.copy_running_to_startup(server).unwrap();
        assert!(required_features(&restored).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &restored)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn virtual_snmp_config_rejects_addresses_secrets_and_write_capability() {
        use netlab_topology::snmp::Config;
        for data in [
            serde_json::json!({"enabled":true, "endpoint":"127.0.0.1"}),
            serde_json::json!({"enabled":true, "community":"example"}),
            serde_json::json!({"enabled":true, "allow_write":true}),
            serde_json::json!({"enabled":"yes"}),
            serde_json::json!({}),
        ] {
            assert!(serde_json::from_value::<Config>(data).is_err());
        }
    }

    #[test]
    fn virtual_ntp_archive_keeps_startup_separate_and_old_projects_byte_identical() {
        use netlab_topology::ntp::{Config, MAX_OFFSET_MS};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Clock".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        assert_eq!(project.ntp_config(server, false), None);
        let startup = Config::new(true, -MAX_OFFSET_MS).unwrap();
        let running = Config::new(false, 1200).unwrap();
        assert_eq!(
            project.set_running_ntp_config(client, Some(startup)),
            Err(netlab_topology::Error::InvalidNtpEndpoint)
        );
        project
            .set_running_ntp_config(server, Some(startup))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_ntp_config(server, Some(running))
            .unwrap();
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(required_features(&project), vec![NTP_SETTINGS]);
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        assert_eq!(restored.ntp_config(server, false), Some(running));
        assert_eq!(restored.ntp_config(server, true), Some(startup));
        restored.set_running_ntp_config(server, None).unwrap();
        assert_eq!(required_features(&restored), vec![NTP_SETTINGS]);
        restored.restore_startup(server).unwrap();
        assert_eq!(restored.ntp_config(server, false), Some(startup));
        restored.set_running_ntp_config(server, None).unwrap();
        restored.copy_running_to_startup(server).unwrap();
        assert!(required_features(&restored).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &restored)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn virtual_ntp_rejects_impossible_values_unknown_fields_and_nonservers() {
        use netlab_topology::ntp::{Config, MAX_OFFSET_MS};
        for impossible in [i32::MIN, -MAX_OFFSET_MS - 1, MAX_OFFSET_MS + 1, i32::MAX] {
            assert_eq!(Config::new(true, impossible), None);
            assert!(
                serde_json::from_value::<Config>(
                    serde_json::json!({"enabled":true, "offset_ms": impossible})
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<Config>(
                serde_json::json!({"enabled":true, "offset_ms": 0, "system_clock":true})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Config>(
                serde_json::json!({"enabled":true, "offset_ms": 0.125})
            )
            .is_err()
        );
        assert_eq!(Config::new(true, 0).unwrap().offset_ms(), 0);
        let project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let wrong_profile = format!(
            r#"[[{},{{"running":{{"disabled_ports":[]}},"startup":{{"disabled_ports":[],"ntp":{{"enabled":true,"offset_ms":0}}}}}}]]"#,
            client.get()
        );
        let snapshot =
            serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(&wrong_profile).unwrap();
        assert!(project.with_configuration(snapshot).is_err());
    }

    #[test]
    fn virtual_mail_archive_only_saves_config_and_does_not_change_legacy_bytes() {
        use netlab_topology::mail::Config;
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Mail lab".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let startup = Config::new(true, false, ["b@mail.example", "a@mail.example"]).unwrap();
        let running = Config::new(false, true, ["b@mail.example"]).unwrap();
        assert_eq!(
            startup.aliases().map(|ali| ali.local()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(
            project.set_running_mail_config(client, Some(startup.clone())),
            Err(netlab_topology::Error::InvalidMailEndpoint)
        );
        project
            .set_running_mail_config(server, Some(startup.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_mail_config(server, Some(running.clone()))
            .unwrap();
        assert_eq!(required_features(&project), vec![MAIL_SETTINGS]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.mail_config(server, false), Some(&running));
        assert_eq!(reopened.mail_config(server, true), Some(&startup));
        reopened.set_running_mail_config(server, None).unwrap();
        assert_eq!(required_features(&reopened), vec![MAIL_SETTINGS]);
        reopened.restore_startup(server).unwrap();
        assert_eq!(reopened.mail_config(server, false), Some(&startup));
        reopened.set_running_mail_config(server, None).unwrap();
        reopened.copy_running_to_startup(server).unwrap();
        assert!(required_features(&reopened).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &reopened)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn virtual_mail_archive_rejects_nonlab_aliases_or_runtime_fields() {
        use netlab_topology::mail::Config;
        for data in [
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": []}),
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": ["a@external.example"]}),
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": ["a@mail.example", "a@mail.example"]}),
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": (0..9).map(|i| format!("lab{i}@mail.example")).collect::<Vec<_>>()}),
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": ["a@mail.example"], "messages": []}),
            serde_json::json!({"smtp_enabled": true, "pop3_enabled": false, "aliases": ["a@mail.example"], "password": "forbidden"}),
        ] {
            assert!(serde_json::from_value::<Config>(data).is_err());
        }
        let project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        for startup in [false, true] {
            let config = serde_json::json!({"disabled_ports": [], "mail": {"smtp_enabled": true, "pop3_enabled": false, "aliases": ["a@mail.example"]}});
            let empty = serde_json::json!({"disabled_ports": []});
            let (running, saved) = if startup {
                (empty, config)
            } else {
                (config, empty)
            };
            let snapshot = serde_json::from_value::<netlab_topology::ConfigurationSnapshot>(
                serde_json::json!([[client.get(), {"running": running, "startup": saved}]]),
            )
            .unwrap();
            assert!(project.clone().with_configuration(snapshot).is_err());
        }
    }

    #[test]
    fn virtual_syslog_archive_stores_only_settings_and_preserves_old_bytes() {
        use netlab_topology::syslog::Config;
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Journal".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let startup = Config::new(true, 4).unwrap();
        let running = Config::new(false, 0).unwrap();
        assert_eq!(project.syslog_config(server, false), None);
        assert_eq!(
            project.set_running_syslog_config(client, Some(startup)),
            Err(netlab_topology::Error::InvalidSyslogEndpoint)
        );
        assert!(startup.accepts(0) && startup.accepts(4) && !startup.accepts(5));
        assert!(!running.accepts(0) && !Config::default().accepts(7));
        project
            .set_running_syslog_config(server, Some(startup))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_syslog_config(server, Some(running))
            .unwrap();
        assert_eq!(required_features(&project), vec![SYSLOG_SETTINGS]);
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.syslog_config(server, false), Some(running));
        assert_eq!(reopened.syslog_config(server, true), Some(startup));
        reopened.set_running_syslog_config(server, None).unwrap();
        assert_eq!(required_features(&reopened), vec![SYSLOG_SETTINGS]);
        let archive = write_to(Cursor::new(Vec::new()), &reopened).unwrap();
        reopened = read_from(archive).unwrap().project;
        assert_eq!(reopened.syslog_config(server, false), None);
        reopened.restore_startup(server).unwrap();
        assert_eq!(reopened.syslog_config(server, false), Some(startup));
        reopened.set_running_syslog_config(server, None).unwrap();
        reopened.copy_running_to_startup(server).unwrap();
        assert!(required_features(&reopened).is_empty());
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &reopened)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn virtual_syslog_rejects_bad_threshold_and_embedded_journal_or_nonservers() {
        use netlab_topology::syslog::Config;
        assert_eq!(Config::new(true, 8), None);
        assert_eq!(Config::new(true, 7).unwrap().max_severity(), 7);
        for bad in [
            serde_json::json!({"enabled": true, "max_severity": 8}),
            serde_json::json!({"enabled": true, "max_severity": -1}),
            serde_json::json!({"enabled": true, "max_severity": 1.5}),
            serde_json::json!({"enabled": true}),
            serde_json::json!({"enabled": true, "max_severity": 7, "records": []}),
        ] {
            assert!(serde_json::from_value::<Config>(bad).is_err());
        }
        let project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        for startup in [false, true] {
            let settings = serde_json::json!({"disabled_ports": [], "syslog": {"enabled": true, "max_severity": 7}});
            let empty = serde_json::json!({"disabled_ports": []});
            let (current, saved) = if startup {
                (empty, settings)
            } else {
                (settings, empty)
            };
            let snapshot = serde_json::from_value::<netlab_topology::ConfigurationSnapshot>(
                serde_json::json!([[client.get(), {"running": current, "startup": saved}]]),
            )
            .unwrap();
            assert!(project.clone().with_configuration(snapshot).is_err());
        }
    }

    #[test]
    fn device_files_round_trip_without_becoming_startup_or_copying_to_new_devices() {
        use netlab_topology::vfs::{Error as FileError, FileName, Role, Write as FileWrite};
        let mut project = Project::from_topology(fixture());
        let pc = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        let switch = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Switch)
            .unwrap()
            .0;
        let file = FileName::parse("notes.txt").unwrap();
        let baseline = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        assert_eq!(
            project.write_device_file(switch, Role::Editor, file, FileWrite::Create, vec![]),
            Err(FileError::UnsupportedDevice)
        );
        for role in [Role::Guest, Role::Reader] {
            assert_eq!(
                project.remove_device_file(pc, role, file),
                Err(FileError::Permission)
            );
        }
        project
            .write_device_file(pc, Role::Editor, file, FileWrite::Create, vec![1])
            .unwrap();
        project.copy_running_to_startup(pc).unwrap();
        project
            .write_device_file(pc, Role::Editor, file, FileWrite::Replace, vec![0, 42, 255])
            .unwrap();
        project.restore_startup(pc).unwrap();
        assert_eq!(
            project.read_device_file(pc, Role::Reader, file).unwrap(),
            [0, 42, 255]
        );
        assert_eq!(required_features(&project), vec![DEVICE_FILES]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        let other = restored
            .copy_device(pc, "Copy".into(), Position { x: 60, y: 40 })
            .unwrap();
        assert_eq!(restored.device_files(other, Role::Reader).unwrap().len(), 0);
        restored
            .write_device_file(other, Role::Editor, file, FileWrite::Create, vec![9])
            .unwrap();
        assert_eq!(
            restored.read_device_file(pc, Role::Reader, file).unwrap(),
            [0, 42, 255]
        );
        restored.apply(Command::Remove(other)).unwrap();
        assert_eq!(restored, project.historical(&restored));
        restored.remove_device_file(pc, Role::Editor, file).unwrap();
        assert!(!restored.has_device_files());
        assert_eq!(
            restored.read_device_file(pc, Role::Reader, file),
            Err(FileError::NotFound)
        );
        assert!(restored.configuration_snapshot() == Default::default());

        let mut legacy = read_from(Cursor::new(baseline.clone())).unwrap().project;
        legacy
            .write_device_file(pc, Role::Editor, file, FileWrite::Create, vec![])
            .unwrap();
        legacy.remove_device_file(pc, Role::Editor, file).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &legacy)
                .unwrap()
                .into_inner(),
            baseline
        );
    }

    #[test]
    fn device_file_archive_rejects_wrong_device_or_excess_storage() {
        use netlab_topology::{
            ConfigurationSnapshot,
            vfs::{Error as FileError, FileName, MAX_FILE_BYTES, Role, Write as FileWrite},
        };
        let mut project = Project::from_topology(fixture());
        let switch = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Switch)
            .unwrap()
            .0;
        let config = |files| {
            serde_json::json!({
                "running": {"disabled_ports": []},
                "startup": {"disabled_ports": []},
                "device_files": files,
            })
        };
        let wrong: ConfigurationSnapshot = serde_json::from_value(serde_json::json!([[
            switch.get(),
            config(serde_json::json!([["x", ""]]))
        ]]))
        .unwrap();
        assert!(project.clone().with_configuration(wrong).is_err());

        let bytes = vec![192; MAX_FILE_BYTES];
        let mut excessive = Vec::new();
        let mut failures = 0;
        for i in 0..9 {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile: Profile::Server,
                    name: format!("Server {i}"),
                    position: Position { x: i, y: 90 },
                })
                .unwrap()
            else {
                panic!("missing fixture server")
            };
            let mut files = Vec::new();
            for n in ["a", "b", "c", "d"] {
                files.push(serde_json::json!([n, "c0".repeat(MAX_FILE_BYTES)]));
                let name = FileName::parse(n).unwrap();
                let before = project.clone();
                match project.write_device_file(
                    id,
                    Role::Editor,
                    name,
                    FileWrite::Create,
                    bytes.clone(),
                ) {
                    Ok(()) => {}
                    Err(FileError::ProjectQuota) => {
                        failures += 1;
                        assert_eq!(before, project);
                    }
                    Err(error) => panic!("unexpected file error {error:?}"),
                }
            }
            excessive.push(serde_json::json!([
                id.get(),
                config(serde_json::Value::Array(files))
            ]));
        }
        assert!(failures > 0);
        let excessive: ConfigurationSnapshot =
            serde_json::from_value(serde_json::Value::Array(excessive)).unwrap();
        assert!(project.clone().with_configuration(excessive).is_err());
        assert_eq!(
            read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
                .unwrap()
                .project,
            project
        );
    }

    #[test]
    fn virtual_tftp_archive_is_opt_in_and_keeps_startup_separate() {
        use netlab_topology::tftp::{Config, FileName};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        assert!(required_features(&project).is_empty());
        assert_eq!(
            project.set_running_tftp_config(client, Some(Config::default())),
            Err(netlab_topology::Error::InvalidTftpEndpoint)
        );
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Files".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let name = FileName::parse("lab-01.bin").unwrap();
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        config.files.insert(name, vec![0, 0x80, 0xff]).unwrap();
        project
            .set_running_tftp_config(server, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        config.allow_writes = true;
        config.files.remove(name);
        config.files.insert(name, vec![42]).unwrap();
        project
            .set_running_tftp_config(server, Some(config))
            .unwrap();
        assert_eq!(required_features(&project), vec![TFTP_SETTINGS]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        let running = restored.tftp_config(server, false).unwrap();
        assert!(running.allow_writes);
        assert_eq!(running.files.get(name), Some([42].as_slice()));
        restored.restore_startup(server).unwrap();
        let startup = restored.tftp_config(server, false).unwrap();
        assert!(!startup.allow_writes);
        assert_eq!(startup.files.get(name), Some([0, 0x80, 0xff].as_slice()));
        let wrong_profile = format!(
            r#"[[{},{{"running":{{"disabled_ports":[],"tftp":{{"enabled":true,"allow_writes":true,"files":[]}}}},"startup":{{"disabled_ports":[]}}}}]]"#,
            client.get()
        );
        let snapshot =
            serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(&wrong_profile).unwrap();
        assert!(project.with_configuration(snapshot).is_err());
    }

    #[test]
    fn virtual_ftp_archive_is_opt_in_and_keeps_startup_separate() {
        use netlab_topology::ftp::{Config, FileName};
        let mut project = Project::from_topology(fixture());
        let client = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Computer)
            .unwrap()
            .0;
        assert!(required_features(&project).is_empty());
        assert_eq!(
            project.set_running_ftp_config(client, Some(Config::default())),
            Err(netlab_topology::Error::InvalidFtpEndpoint)
        );
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Files".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let name = FileName::parse("lab-01.bin").unwrap();
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        config.files.insert(name, vec![0, 0x80, 0xff]).unwrap();
        project
            .set_running_ftp_config(server, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        config.allow_writer = true;
        assert!(project.tftp_config(server, false).is_none());
        config.files.remove(name);
        config.files.insert(name, vec![42]).unwrap();
        project
            .set_running_ftp_config(server, Some(config))
            .unwrap();
        assert_eq!(required_features(&project), vec![FTP_SETTINGS]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        assert_eq!(restored, project);
        let running = restored.ftp_config(server, false).unwrap();
        assert!(running.allow_writer);
        assert_eq!(running.files.get(name), Some([42].as_slice()));
        restored.restore_startup(server).unwrap();
        let startup = restored.ftp_config(server, false).unwrap();
        assert!(!startup.allow_writer);
        assert_eq!(startup.files.get(name), Some([0, 0x80, 0xff].as_slice()));
        let wrong_profile = format!(
            r#"[[{},{{"running":{{"disabled_ports":[],"ftp":{{"enabled":true,"allow_writer":true,"allow_reader":false,"files":[]}}}},"startup":{{"disabled_ports":[]}}}}]]"#,
            client.get()
        );
        let snapshot =
            serde_json::from_str::<netlab_topology::ConfigurationSnapshot>(&wrong_profile).unwrap();
        assert!(project.with_configuration(snapshot).is_err());
    }

    #[test]
    fn virtual_ftp_enforces_limits_on_mutation_and_decode() {
        use netlab_topology::ftp::{FileError, FileName, MAX_FILE_BYTES, MAX_FILES, Store};
        let name = FileName::parse("lab.bin").unwrap();
        let mut store = Store::default();
        assert_eq!(
            store.insert(name, vec![0; MAX_FILE_BYTES + 1]),
            Err(FileError::TooLarge)
        );
        store.insert(name, vec![0; MAX_FILE_BYTES]).unwrap();
        assert_eq!(store.insert(name, vec![]), Err(FileError::AlreadyExists));
        for index in 1..MAX_FILES {
            let name = format!("file-{index}.dat");
            store
                .insert(FileName::parse(&name).unwrap(), vec![])
                .unwrap();
        }
        assert_eq!(
            store.insert(FileName::parse("extra").unwrap(), vec![]),
            Err(FileError::StorageFull)
        );
        let value = serde_json::to_value(&store).unwrap();
        assert_eq!(
            serde_json::from_value::<Store>(value.clone()).unwrap(),
            store
        );
        let mut files = value.as_array().unwrap().clone();
        files.push(serde_json::json!(["extra", ""]));
        for invalid in [
            serde_json::Value::Array(files),
            serde_json::json!([["lab.bin", "00".repeat(MAX_FILE_BYTES + 1)]]),
            serde_json::json!([["../lab.bin", "ff"]]),
            serde_json::json!([["lab.bin", "ff"], ["lab.bin", "00"]]),
        ] {
            assert!(serde_json::from_value::<Store>(invalid).is_err());
        }
    }

    #[test]
    fn virtual_ftp_project_budget_counts_both_copies_atomically() {
        use netlab_topology::ftp::{Config, FileName, MAX_FILE_BYTES, MAX_FILES};
        let mut project = Project::from_topology(fixture());
        let mut config = Config::default();
        for index in 0..MAX_FILES {
            let name = format!("lab-{index}.bin");
            config
                .files
                .insert(FileName::parse(&name).unwrap(), vec![0; MAX_FILE_BYTES])
                .unwrap();
        }
        let mut servers = Vec::new();
        for index in 0..5 {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile: Profile::Server,
                    name: format!("FTP {index}"),
                    position: Position { x: 30, y: 30 },
                })
                .unwrap()
            else {
                panic!("server missing")
            };
            servers.push(id);
        }
        for &id in &servers[..4] {
            project
                .set_running_ftp_config(id, Some(config.clone()))
                .unwrap();
            project.copy_running_to_startup(id).unwrap();
        }
        assert_eq!(project.available_ftp_bytes(), 0);
        let full = project.clone();
        let encoded = write_to(Cursor::new(Vec::new()), &full).unwrap();
        assert_eq!(read_from(encoded).unwrap().project, full);
        assert_eq!(
            project.set_running_ftp_config(servers[4], Some(config)),
            Err(netlab_topology::Error::FtpProjectStorageFull)
        );
        assert_eq!(project, full);
        project.set_running_ftp_config(servers[0], None).unwrap();
        assert_eq!(project.available_ftp_bytes(), MAX_FILES * MAX_FILE_BYTES);
        project.restore_startup(servers[0]).unwrap();
        assert_eq!(project, full);
    }

    #[test]
    fn virtual_tftp_rejects_bad_names_data_duplicates_and_archive_quotas() {
        use netlab_topology::tftp::{Config, MAX_FILE_BYTES, MAX_FILES};
        for files in [
            serde_json::json!([["../fake.cfg", "00"]]),
            serde_json::json!([["good.cfg", "0"]]),
            serde_json::json!([["good.cfg", "aX"]]),
            serde_json::json!([["good.cfg", "00".repeat(MAX_FILE_BYTES + 1)]]),
            serde_json::json!([["good.cfg", "aa"], ["good.cfg", "bb"]]),
            serde_json::json!(
                (0..MAX_FILES + 1)
                    .map(|i| (format!("f{i}"), ""))
                    .collect::<Vec<_>>()
            ),
            serde_json::json!(
                (0..5)
                    .map(|i| (format!("f{i}"), "00".repeat(MAX_FILE_BYTES)))
                    .collect::<Vec<_>>()
            ),
        ] {
            assert!(
                serde_json::from_value::<Config>(
                    serde_json::json!({"enabled":true,"allow_writes":true,"files":files})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn virtual_tftp_global_budget_includes_startup_and_rejects_without_mutation() {
        use netlab_topology::tftp::{Config, FileName, MAX_FILE_BYTES};
        let mut project = Project::from_topology(fixture());
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        for i in 0..4 {
            config
                .files
                .insert(
                    FileName::parse(&format!("f{i}")).unwrap(),
                    vec![i; MAX_FILE_BYTES],
                )
                .unwrap();
        }
        let mut servers = Vec::new();
        for i in 0..4 {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile: Profile::Server,
                    name: format!("S{i}"),
                    position: Position { x: 30 + i, y: 30 },
                })
                .unwrap()
            else {
                panic!("server missing")
            };
            servers.push(id);
        }
        for &id in &servers[..3] {
            project
                .set_running_tftp_config(id, Some(config.clone()))
                .unwrap();
        }
        project.copy_running_to_startup(servers[0]).unwrap();
        let before = project.clone();
        assert_eq!(
            project.set_running_tftp_config(servers[3], Some(config)),
            Err(netlab_topology::Error::TftpProjectStorageFull)
        );
        assert_eq!(
            project.copy_running_to_startup(servers[1]),
            Err(netlab_topology::Error::TftpProjectStorageFull)
        );
        assert_eq!(project, before);
        let mut oversized = serde_json::to_value(project.configuration_snapshot()).unwrap();
        let configs = oversized.as_array_mut().unwrap();
        let mut duplicate = configs[1].clone();
        duplicate[0] = serde_json::json!(servers[3].get());
        configs.push(duplicate);
        let snapshot = serde_json::from_value(oversized).unwrap();
        assert_eq!(
            project.clone().with_configuration(snapshot),
            Err(netlab_topology::Error::TftpProjectStorageFull)
        );
        let archive = write_to(Cursor::new(Vec::new()), &project).unwrap();
        assert_eq!(read_from(archive).unwrap().project, project);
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
            serde_json::json!([[
                "/index.html",
                "x".repeat(netlab_topology::http::MAX_PAGE_BYTES + 1)
            ]]),
            serde_json::json!([["/index.html", "a"], ["/index.html", "b"]]),
        ] {
            assert!(
                serde_json::from_value::<Config>(serde_json::json!({"enabled":true,"files":files}))
                    .is_err()
            );
        }
    }

    #[test]
    fn dns_extra_records_opt_in_round_trip_and_keep_older_bytes() {
        use netlab_topology::dns::{AliasRecord, Config, ExtraData, ExtraKind, Name};
        let name = |s: &str| Name::parse(s).unwrap();
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "DNS".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let mut config: Config = serde_json::from_str(
            r#"{"enabled":true,"zone":[["lab.example",{"address":"192.0.2.42","ttl":60}],["alias.example",{"kind":"CNAME","target":"lab.example","ttl":30}]]}"#
        ).unwrap();
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        let original = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let older = config.clone();
        let owner = name("lab.example");
        for (r, ttl) in [
            (
                ExtraData::Mx {
                    preference: 10,
                    exchange: name("mx1.example"),
                },
                60,
            ),
            (
                ExtraData::Mx {
                    preference: 20,
                    exchange: name("mx2.example"),
                },
                60,
            ),
            (ExtraData::Ns(name("ns1.example")), 30),
            (ExtraData::Txt("Проверка".into()), 15),
        ] {
            assert!(config.zone.insert_extra(owner.clone(), r, ttl));
        }
        let ptr = name("42.2.0.192.in-addr.arpa");
        assert!(
            config
                .zone
                .insert_extra(ptr.clone(), ExtraData::Ptr(owner.clone()), 120)
        );
        let alias = AliasRecord {
            target: name("ns1.example"),
            ttl: 30,
        };
        assert!(!config.zone.put_alias(ptr.clone(), alias));
        assert!(
            !config
                .zone
                .insert_extra(name("alias.example"), ExtraData::Txt("no".into()), 60)
        );
        assert!(
            !config
                .zone
                .insert_extra(owner.clone(), ExtraData::Ns(name("ns2.example")), 45)
        );
        assert!(
            !config
                .zone
                .insert_extra(owner.clone(), ExtraData::Txt("я".repeat(128)), 15)
        );
        assert!(
            !config.zone.insert_extra(
                owner.clone(),
                ExtraData::Txt(
                    "line
"
                    .into()
                ),
                15
            )
        );

        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        project.copy_running_to_startup(server).unwrap();
        project
            .set_running_dns_config(server, Some(older.clone()))
            .unwrap();
        assert_eq!(
            required_features(&project),
            vec![DNS_SETTINGS, DNS_CNAME, DNS_EXTRA]
        );
        let reopened = read_from(write_to(Cursor::new(Vec::new()), &project).unwrap())
            .unwrap()
            .project;
        let zone = &reopened.dns_config(server, true).unwrap().zone;
        assert_eq!(reopened.dns_config(server, true), Some(&config));
        assert_eq!(zone.extra(&owner, ExtraKind::Mx).unwrap().values().len(), 2);
        assert!(zone.contains_name(&ptr));
        assert!(
            !reopened
                .dns_config(server, false)
                .unwrap()
                .zone
                .has_extra_records()
        );
        project.copy_running_to_startup(server).unwrap();
        assert_eq!(required_features(&project), vec![DNS_SETTINGS, DNS_CNAME]);
        let mut baseline = read_from(Cursor::new(&original)).unwrap().project;
        baseline.copy_running_to_startup(server).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &project)
                .unwrap()
                .into_inner(),
            write_to(Cursor::new(Vec::new()), &baseline)
                .unwrap()
                .into_inner()
        );
    }

    #[test]
    fn dns_extra_rrsets_reject_duplicate_invalid_and_over_capacity_records() {
        use netlab_topology::dns::{ExtraData, ExtraKind, MAX_RR_TTL, Name, Zone};
        let name = |s: &str| Name::parse(s).unwrap();
        let mut zone = Zone::default();
        for index in 0..256 {
            let owner = name(&format!("lab{}.example", index / 8));
            assert!(zone.insert_extra(owner, ExtraData::Txt(index.to_string()), MAX_RR_TTL));
        }
        let owner = name("lab0.example");
        assert!(!zone.insert_extra(name("overflow.example"), ExtraData::Ptr(owner.clone()), 1));
        assert_eq!(
            zone.remove_extra(&owner, ExtraKind::Txt)
                .unwrap()
                .values()
                .len(),
            8
        );
        assert!(!zone.contains_name(&owner));
        for n in 0..8 {
            assert!(zone.insert_extra(owner.clone(), ExtraData::Txt(n.to_string()), 0));
        }
        zone.remove_extra(&name("lab31.example"), ExtraKind::Txt)
            .unwrap();
        assert!(!zone.insert_extra(owner.clone(), ExtraData::Txt("9".into()), 0));
        assert!(!zone.insert_extra(
            name("ttl.example"),
            ExtraData::Ptr(owner.clone()),
            MAX_RR_TTL + 1
        ));
        let bad = [
            r#"[["lab.example",{"kind":"TXT","text":"ok","ttl":1,"ignore":true}]]"#,
            r#"[["lab.example",{"kind":"MX","preference":65536,"exchange":"mx.example","ttl":1}]]"#,
            r#"[["lab.example",{"kind":"NS","target":"https://ns.example","ttl":1}]]"#,
            r#"[["lab.example",{"kind":"TXT","text":"ok","ttl":1}],["lab.example",{"kind":"TXT","text":"ok","ttl":1}]]"#,
            r#"[["lab.example",{"kind":"PTR","target":"ns.example","ttl":1}],["lab.example",{"kind":"CNAME","target":"ns.example","ttl":1}]]"#,
        ];
        for json in bad {
            assert!(serde_json::from_str::<Zone>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn dns_cname_opt_in_round_trip_keeps_a_and_aaaa_archive_bytes() {
        use netlab_topology::dns::{AliasRecord, Config, Name};
        let original_json = r#"{"enabled":true,"zone":[["lab.test",{"address":"192.0.2.42","ttl":60}],["lab.test",{"address":"2001:db8::42","ttl":60}]]}"#;
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "DNS".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let mut config: Config = serde_json::from_str(original_json).unwrap();
        assert_eq!(serde_json::to_string(&config).unwrap(), original_json);
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        let original = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();

        let owner = Name::parse("Alias.TEST.").unwrap();
        let alias = AliasRecord {
            target: Name::parse("Lab.TEST.").unwrap(),
            ttl: 30,
        };
        assert!(config.zone.put_alias(owner.clone(), alias.clone()));
        assert!(config.zone.contains_name(&owner));
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(
            required_features(&project),
            vec![DNS_SETTINGS, DNS_AAAA, DNS_CNAME]
        );
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        let zone = &restored.dns_config(server, false).unwrap().zone;
        assert_eq!(zone.alias(&owner), Some(&alias));
        assert!(zone.get(&owner).is_none());
        assert!(zone.ipv6(&owner).is_none());

        assert_eq!(config.zone.remove_alias(&owner), Some(alias.clone()));
        let mut startup_only = restored.clone();
        startup_only.copy_running_to_startup(server).unwrap();
        startup_only
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(
            required_features(&startup_only),
            vec![DNS_SETTINGS, DNS_AAAA, DNS_CNAME]
        );
        assert!(
            startup_only
                .dns_config(server, false)
                .unwrap()
                .zone
                .alias(&owner)
                .is_none()
        );
        let reopened = read_from(write_to(Cursor::new(Vec::new()), &startup_only).unwrap())
            .unwrap()
            .project;
        assert_eq!(
            reopened
                .dns_config(server, true)
                .unwrap()
                .zone
                .alias(&owner),
            Some(&alias)
        );

        restored
            .set_running_dns_config(server, Some(config))
            .unwrap();
        assert_eq!(required_features(&restored), vec![DNS_SETTINGS, DNS_AAAA]);
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &restored)
                .unwrap()
                .into_inner(),
            original
        );
    }

    #[test]
    fn dns_cname_validates_limits_and_rolls_back_invalid_graphs() {
        use netlab_topology::dns::{
            AliasRecord, Config, MAX_ALIAS_HOPS, MAX_RR_TTL, Name, Record, RecordV6, Zone,
        };
        let name = |i| Name::parse(&format!("host-{i}.example")).unwrap();
        let rr = |i| AliasRecord {
            target: name(i),
            ttl: 60,
        };
        let mut zone = Zone::default();
        for i in 0..MAX_ALIAS_HOPS {
            assert!(zone.put_alias(name(i), rr(i + 1)));
        }
        let before = zone.clone();
        assert!(!zone.put_alias(name(MAX_ALIAS_HOPS), rr(0)));
        assert!(!zone.put_alias(name(MAX_ALIAS_HOPS), rr(MAX_ALIAS_HOPS + 1)));
        assert!(!zone.put_alias(name(1), rr(0)));
        assert!(!zone.put_alias(
            name(0),
            AliasRecord {
                target: name(200),
                ttl: MAX_RR_TTL + 1
            }
        ));
        assert_eq!(zone, before);
        let a = Record {
            address: "192.0.2.42".parse().unwrap(),
            ttl: 60,
        };
        let aaaa = RecordV6 {
            address: "2001:db8::42".parse().unwrap(),
            ttl: 60,
        };
        assert!(!zone.put(name(0), a));
        assert!(!zone.insert_ipv6(name(1), aaaa));
        assert!(zone.put(name(20), a));
        assert!(zone.insert_ipv6(name(21), aaaa));
        assert!(!zone.put_alias(name(20), rr(42)));
        assert!(!zone.put_alias(name(21), rr(42)));
        for i in 32..(32 + 256 - MAX_ALIAS_HOPS - 2) {
            assert!(zone.put_alias(name(i), rr(600)));
        }
        assert!(!zone.put_alias(name(700), rr(600)));
        assert!(zone.put_alias(name(32), rr(601)));
        for json in [
            r#"[["a.example",{"kind":"CNAME","target":"bad..example","ttl":1}]]"#,
            r#"[["a.example",{"kind":"CNAME","target":"a.example","ttl":1}]]"#,
            r#"[["a.example",{"kind":"CNAME","target":"b.example","ttl":2147483648}]]"#,
            r#"[["a.example",{"kind":"CNAME","target":"b.example","ttl":1}],["A.example.",{"kind":"CNAME","target":"c.example","ttl":1}]]"#,
            r#"[["a.example",{"kind":"CNAME","target":"b.example","ttl":1}],["a.example",{"address":"192.0.2.42","ttl":1}]]"#,
            r#"[["a.example",{"address":"2001:db8::42","ttl":1}],["a.example",{"kind":"CNAME","target":"b.example","ttl":1}]]"#,
        ] {
            assert!(
                serde_json::from_str::<Config>(&format!(r#"{{"enabled":true,"zone":{json}}}"#))
                    .is_err(),
                "{json}"
            );
        }
    }

    #[test]
    fn dns_aaaa_feature_is_opt_in_preserves_a_entries_and_disappears_after_last_aaaa() {
        use netlab_topology::dns::{Config, Name, RecordV6};
        let legacy_json =
            r#"{"enabled":true,"zone":[["lab.test",{"address":"192.0.2.42","ttl":60}]]}"#;
        let mut project = Project::from_topology(fixture());
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "DNS".into(),
                position: Position { x: 30, y: 30 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let mut config: Config = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(serde_json::to_string(&config).unwrap(), legacy_json);
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        let original = write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        project.copy_running_to_startup(server).unwrap();
        let owner = Name::parse("Lab.TEST.").unwrap();
        let addresses = [
            "2001:db8:40::1".parse().unwrap(),
            "2001:db8:40::2".parse().unwrap(),
        ];
        for address in addresses.into_iter().rev() {
            assert!(
                config
                    .zone
                    .insert_ipv6(owner.clone(), RecordV6 { address, ttl: 30 })
            );
        }
        assert_eq!(config.zone.get(&owner).unwrap().ttl, 60);
        assert!(config.zone.contains_name(&owner));
        project
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(required_features(&project), vec![DNS_SETTINGS, DNS_AAAA]);
        let encoded = write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut restored = read_from(encoded).unwrap().project;
        let current = &restored.dns_config(server, false).unwrap().zone;
        assert_eq!(current.ipv6(&owner).unwrap().ttl(), 30);
        assert_eq!(
            current
                .ipv6(&owner)
                .unwrap()
                .addresses()
                .collect::<Vec<_>>(),
            addresses
        );
        assert!(
            restored
                .dns_config(server, true)
                .unwrap()
                .zone
                .ipv6(&owner)
                .is_none()
        );
        let mut startup_only = restored.clone();
        startup_only.copy_running_to_startup(server).unwrap();
        for address in addresses {
            assert!(config.zone.remove_ipv6(&owner, address));
        }
        assert!(config.zone.contains_name(&owner));
        restored
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(required_features(&restored), vec![DNS_SETTINGS]);
        startup_only
            .set_running_dns_config(server, Some(config.clone()))
            .unwrap();
        assert_eq!(
            required_features(&startup_only),
            vec![DNS_SETTINGS, DNS_AAAA]
        );
        assert!(
            startup_only
                .dns_config(server, false)
                .unwrap()
                .zone
                .ipv6(&owner)
                .is_none()
        );
        assert!(
            startup_only
                .dns_config(server, true)
                .unwrap()
                .zone
                .ipv6(&owner)
                .is_some()
        );
        let mut clean = read_from(Cursor::new(&original)).unwrap().project;
        clean.set_running_dns_config(server, Some(config)).unwrap();
        assert_eq!(
            write_to(Cursor::new(Vec::new()), &clean)
                .unwrap()
                .into_inner(),
            original
        );
    }

    #[test]
    fn dns_aaaa_enforces_rrset_ttl_distinctness_and_combined_zone_limits() {
        use netlab_topology::dns::{Config, MAX_AAAA_PER_NAME, MAX_RR_TTL};
        let parse = |zone: serde_json::Value| {
            serde_json::from_value::<Config>(serde_json::json!({"enabled":true,"zone":zone}))
        };
        let v6 = |name: &str, address: &str, ttl: u32| serde_json::json!([name, {"address":address,"ttl":ttl}]);
        assert!(
            parse(serde_json::json!([v6(
                "lab.test",
                "2001:db8::1",
                MAX_RR_TTL + 1
            )]))
            .is_err()
        );
        assert!(
            parse(serde_json::json!([
                v6("lab.test", "2001:db8::1", 10),
                v6("LAB.TEST.", "2001:0db8::1", 10)
            ]))
            .is_err()
        );
        assert!(
            parse(serde_json::json!([
                v6("lab.test", "2001:db8::1", 10),
                v6("lab.test", "2001:db8::2", 11)
            ]))
            .is_err()
        );
        let mut full: Vec<_> = (0..MAX_AAAA_PER_NAME)
            .map(|i| v6("lab.test", &format!("2001:db8::{i:x}"), 0))
            .collect();
        assert!(parse(serde_json::json!(full)).is_ok());
        full.push(v6("lab.test", "2001:db8::ff", 0));
        assert!(parse(serde_json::json!(full)).is_err());
        let mut a: Vec<_> = (0..255)
            .map(|i| v6(&format!("pc-{i}.test"), "192.0.2.42", 10))
            .collect();
        a.push(v6("pc-0.test", "2001:db8::1", 10));
        assert!(parse(serde_json::json!(a)).is_ok());
        a.push(v6("pc-1.test", "2001:db8::2", 10));
        assert!(parse(serde_json::json!(a)).is_err());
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
                lease_hints_sha256: None,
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
