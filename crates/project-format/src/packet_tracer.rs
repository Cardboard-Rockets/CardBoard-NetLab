//! Experimental, app-assisted Packet Tracer export. The output is JavaScript for
//! Cisco's documented Script Module API, never a fabricated `.pkt` container.
use crate::Project;
use netlab_packet_core::{DhcpSession, voip::Directory};
use netlab_topology::{
    Endpoint, EquipmentModel, Medium, NodeId, Profile,
    voip::{Config, Lesson},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const BRIDGE: &str = include_str!("packet_tracer_bridge.js");
const SUPPORTED: &[&str] = &[
    "disabled_ports",
    "host_ipv4",
    "host_gateway",
    "host_dns",
    "dhcp_client",
    "dhcp_pools",
    "router_dhcp",
    "interface_ipv4",
    "static_routes",
    "switch_vlan",
    "voip",
    "device_hostname",
    "dhcp_relay",
    "dns",
];

/// Cisco 7960 discovers CME via DHCP option 150. A saved manual SCCP role is
/// redundant only if the existing virtual network proves the same phone number
/// and controller, with no competing client or ambiguous DHCP scope. The source
/// project is never changed; only the exported representation is normalized.
fn normalize_phone_roles(project: &Project) -> Result<BTreeMap<NodeId, String>, String> {
    let manual = project
        .nodes()
        .filter_map(|(id, node)| match project.voip(id, false) {
            Some(Config::Phone {
                controller,
                extension,
                lesson,
            }) => Some((id, node, *controller, extension, *lesson)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if manual.is_empty() {
        return Ok(BTreeMap::new());
    }
    let failure = |name: &str, detail: &str| format!("{name}: {detail}");
    for (id, node, _, _, lesson) in &manual {
        if node.model != Some(EquipmentModel::IpPhone)
            || *lesson != Lesson::Sccp
            || !project.dhcp_client(*id, false)
            || project.host_ipv4(*id, false).is_some()
        {
            return Err(failure(
                &node.name,
                "manual phone export requires a DHCP 7960/SCCP phone",
            ));
        }
    }
    if project.nodes().count() > 64 {
        return Err("Manual phone verification supports up to 64 devices".into());
    }
    let endpoints = project
        .nodes()
        .flat_map(|(node, device)| {
            device
                .ports()
                .iter()
                .map(move |(port, _)| Endpoint { node, port })
        })
        .collect::<Vec<_>>();
    let mut scopes = Vec::new();
    for &ingress in &endpoints {
        if let Some(relay) = project.dhcp_relay(ingress, false) {
            let mut servers = endpoints.iter().copied().filter(|&end| {
                project
                    .interface_ipv4(end, false)
                    .is_some_and(|ip| ip.address() == relay.server())
            });
            let server = servers.next().ok_or("Invalid DHCP relay server")?;
            if servers.next().is_some() {
                return Err("Ambiguous DHCP relay server".into());
            }
            scopes.push((ingress, Some(server)));
        }
        if project.effective_dhcp_pool(ingress, false).is_some() {
            scopes.push((ingress, None));
        }
    }
    let phones = project
        .nodes()
        .filter(|(id, node)| {
            node.model == Some(EquipmentModel::IpPhone)
                && project.dhcp_client(*id, false)
                && project.powered(*id) == Some(true)
        })
        .map(|(id, _)| id)
        .collect::<Vec<_>>();
    if phones.len().saturating_mul(scopes.len()) > 256 {
        return Err("Too many DHCP scope/phone combinations to verify".into());
    }
    let mut choices = BTreeMap::<NodeId, Vec<Option<std::net::Ipv4Addr>>>::new();
    for phone in &phones {
        for &(endpoint, relay) in &scopes {
            let mut session = if let Some(server) = relay {
                DhcpSession::configured_relay_snapshot(project.clone(), endpoint, server)
            } else {
                DhcpSession::configured_snapshot(project.clone(), endpoint)
            }
            .map_err(|_| "Invalid DHCP scope while verifying phone export")?;
            let report = session
                .request_with_retry(
                    Endpoint {
                        node: *phone,
                        port: 0,
                    },
                    1,
                    false,
                )
                .map_err(|_| "DHCP probe failed while verifying phone export")?;
            if let Some(lease) = report.address {
                choices.entry(*phone).or_default().push(lease.tftp_server);
            }
        }
    }
    let mut normalized = BTreeMap::new();
    for (phone, node, requested, extension, _) in manual {
        let source = match choices.get(&phone).map(Vec::as_slice) {
            Some([Some(ip)]) => *ip,
            _ => {
                return Err(failure(
                    &node.name,
                    "manual SCCP role needs one reachable DHCP scope with option 150",
                ));
            }
        };
        if choices
            .iter()
            .any(|(id, options)| *id != phone && options.contains(&Some(source)))
        {
            return Err(failure(
                &node.name,
                "more than one DHCP phone can use this CME; cannot guarantee the explicit extension",
            ));
        }
        let mut controller = endpoints.iter().copied().filter(|&end| {
            project
                .interface_ipv4(end, false)
                .is_some_and(|ip| ip.address() == requested.get())
        });
        let intended = controller.next().ok_or_else(|| {
            failure(
                &node.name,
                "manual controller address is not assigned to a router",
            )
        })?;
        if controller.next().is_some() {
            return Err(failure(
                &node.name,
                "manual controller address is ambiguous",
            ));
        }
        let Some(Config::Cme { settings }) = project.voip(intended.node, false) else {
            return Err(failure(&node.name, "manual controller is not CME"));
        };
        if settings.source.is_none_or(|ip| ip.get() != source)
            || settings.available_numbers().ne(std::iter::once(extension))
        {
            return Err(failure(
                &node.name,
                "DHCP option 150 / CME auto-assigned directory number does not match the manual phone",
            ));
        }
        let sessions = scopes
            .iter()
            .map(|&(endpoint, relay)| {
                if let Some(server) = relay {
                    DhcpSession::configured_relay_snapshot(project.clone(), endpoint, server)
                } else {
                    DhcpSession::configured_snapshot(project.clone(), endpoint)
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Invalid DHCP scope")?;
        let mut session = DhcpSession::combine(sessions).ok_or("No DHCP service")?;
        let report = session
            .request_with_retry(
                Endpoint {
                    node: phone,
                    port: 0,
                },
                2,
                false,
            )
            .map_err(|_| failure(&node.name, "DHCP request failed"))?;
        if report.address.and_then(|lease| lease.tftp_server) != Some(source) {
            return Err(failure(
                &node.name,
                "DHCP option 150 changed during verification",
            ));
        }
        let mut directory = Directory::new(project.clone());
        let registration = directory
            .register_provisioned(phone, &session)
            .map_err(|e| format!("{}: cannot verify CME registration: {e:?}", node.name))?;
        if registration.controller.node != intended.node
            || registration.extension != *extension
            || registration.lesson != Lesson::Sccp
        {
            return Err(failure(
                &node.name,
                "verified CME registration differs from the manual phone",
            ));
        }
        normalized.insert(phone, format!("{}: manual SCCP {} at {} -> DHCP option 150 {} (same CME, same verified number); original CNL unchanged", node.name, extension.as_str(), requested.get(), source));
    }
    Ok(normalized)
}

/// Generate a self-contained expression for the PT Script Module debug interface.
/// Fail closed on unsupported configuration instead of silently dropping it.
pub fn export_plan(project: &Project) -> Result<Value, String> {
    let normalized = normalize_phone_roles(project)?;
    let mut config: BTreeMap<u64, Value> = serde_json::from_value::<Vec<(u64, Value)>>(
        serde_json::to_value(project.configuration_snapshot()).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?
    .into_iter()
    .collect();
    let mut used = BTreeMap::<u64, BTreeSet<u16>>::new();
    let mut links = Vec::new();
    for (_, link) in project.links() {
        if !link.copper_effects.is_disabled() {
            return Err("Packet Tracer bridge cannot preserve simulated cable impairments".into());
        }
        let a = link.ends[0];
        let b = link.ends[1];
        used.entry(a.node.get()).or_default().insert(a.port);
        used.entry(b.node.get()).or_default().insert(b.port);
        links.push(json!({"ends":[[a.node.get(),a.port],[b.node.get(),b.port]],"medium":link.medium,"wiring":link.copper_wiring}));
    }
    let mut nodes = Vec::new();
    let mut names = BTreeSet::new();
    for (id, node) in project.nodes() {
        if node.model == Some(EquipmentModel::WirelessAccessPoint) {
            return Err(format!(
                "{}: autonomous Packet Tracer export does not yet support wireless access points",
                node.name
            ));
        }
        if node.model.is_some_and(EquipmentModel::is_mobile_client) {
            return Err(format!(
                "{}: autonomous Packet Tracer export does not yet support Wi-Fi laptops and smartphones",
                node.name
            ));
        }
        if !names.insert(node.name.clone()) {
            return Err(format!("Duplicate display name: {}", node.name));
        }
        let mut cfg = config.remove(&id.get()).unwrap_or_else(
            || json!({"running":{"disabled_ports":[]},"startup":{"disabled_ports":[]}}),
        );
        let root = cfg.as_object_mut().ok_or("Invalid configuration")?;
        if root.keys().any(|k| k != "running" && k != "startup") {
            return Err(format!(
                "{}: device power, files or other state not supported",
                node.name
            ));
        }
        let mut running = root
            .remove("running")
            .ok_or("Missing running configuration")?;
        let mut startup = root
            .remove("startup")
            .ok_or("Missing startup configuration")?;
        if running != startup && startup != json!({"disabled_ports":[]}) {
            return Err(format!(
                "{}: divergent startup configuration not supported",
                node.name
            ));
        }
        if normalized.contains_key(&id) {
            let equal = running == startup;
            running
                .as_object_mut()
                .ok_or("Invalid running configuration")?
                .remove("voip");
            if equal {
                startup
                    .as_object_mut()
                    .ok_or("Invalid startup configuration")?
                    .remove("voip");
            }
        }
        let c = running.as_object().ok_or("Invalid running configuration")?;
        let unsupported: Vec<_> = c
            .keys()
            .filter(|k| !SUPPORTED.contains(&k.as_str()))
            .collect();
        if !unsupported.is_empty() {
            return Err(format!(
                "{}: unsupported configuration: {:?}",
                node.name, unsupported
            ));
        }
        let ports = used.entry(id.get()).or_default();
        for k in ["interface_ipv4", "dhcp_pools", "dhcp_relay"] {
            if let Some(m) = c.get(k).and_then(Value::as_object) {
                for p in m.keys() {
                    ports.insert(p.parse::<u16>().map_err(|_| "Invalid port index")?);
                }
            }
        }
        if let Some(a) = c.get("disabled_ports").and_then(Value::as_array) {
            for p in a {
                ports.insert(
                    u16::try_from(p.as_u64().ok_or("Invalid disabled port")?)
                        .map_err(|_| "Invalid port index")?,
                );
            }
        }
        if let Some(v) = c.get("switch_vlan") {
            for k in ["ports", "voice_ports"] {
                if let Some(m) = v.get(k).and_then(Value::as_object) {
                    for p in m.keys() {
                        ports.insert(p.parse::<u16>().map_err(|_| "Invalid VLAN port")?);
                    }
                }
            }
        }
        if c.contains_key("host_ipv4")
            || c.contains_key("dhcp_client")
            || c.contains_key("host_gateway")
            || c.contains_key("host_dns")
        {
            ports.insert(0);
        }
        let cme = c
            .get("voip")
            .and_then(|v| v.get("role"))
            .and_then(Value::as_str)
            == Some("Cme");
        let (kind, models): (&str, Vec<&str>) = match node.model {
            Some(EquipmentModel::InternetCloud) => {
                return Err(format!(
                    "{}: external Internet gateway cannot be exported",
                    node.name
                ));
            }
            Some(EquipmentModel::IpPhone) => ("phone", vec!["7960"]),
            Some(EquipmentModel::Router2811) => ("router", vec!["2811"]),
            Some(EquipmentModel::Router4331) if !cme => ("router", vec!["ISR4331", "2911", "1941"]),
            Some(EquipmentModel::Switch2960) => ("switch", vec!["2960-24TT"]),
            Some(EquipmentModel::GenericL3Switch) => ("switch", vec!["3650-24PS", "3560-24PS"]),
            Some(EquipmentModel::GenericPoeSwitch) => ("switch", vec!["3650-24PS", "3560-24PS"]),
            Some(EquipmentModel::GenericFiberSwitch) => {
                ("switch", vec!["Switch-PT", "3650-24PS", "3560-24PS"])
            }
            _ => match node.profile {
                Profile::Router if cme => ("router", vec!["2811"]),
                Profile::Router => (
                    "router",
                    vec!["1941", "2911", "ISR4331", "2811", "Router-PT"],
                ),
                Profile::Switch => (
                    "switch",
                    vec!["2960-24TT", "Switch-PT", "3650-24PS", "3560-24PS"],
                ),
                Profile::Computer => ("pc", vec!["PC-PT"]),
                Profile::Server => ("server", vec!["Server-PT"]),
                Profile::Hub => ("hub", vec!["Hub-PT"]),
                Profile::Repeater => ("repeater", vec!["Repeater-PT"]),
                Profile::Bridge => ("bridge", vec!["Bridge-PT"]),
            },
        };
        if c.contains_key("voip") && !cme {
            return Err(format!("{}: unsupported voice role", node.name));
        }
        let descriptors=ports.iter().map(|&p|{let d=node.port(p).ok_or("Invalid port reference")?; Ok(json!({"id":p,"name":d.name,"medium":d.medium,"speed":if d.medium==Medium::Copper{node.max_copper_speed(p)}else{None}}))}).collect::<Result<Vec<_>,String>>()?;
        let declared = (0u16..=32).filter_map(|p|node.port(p).filter(|d|d.medium==Medium::Copper).map(|d|json!({"id":p,"name":d.name,"medium":d.medium,"speed":node.max_copper_speed(p)}))).collect::<Vec<_>>();
        nodes.push(json!({"id":id.get(),"name":node.name,"position":node.position,"kind":kind,"models":models,"ports":descriptors,"declared":declared,"config":running,"startup":startup}));
    }
    let mut warnings = normalized.into_values().collect::<Vec<_>>();
    if project.notes().next().is_some() {
        warnings.push("Заметки не переносятся в Packet Tracer; сохраните CNL или SVG. / Diagram text annotations are not transferred to Packet Tracer. Keep the CNL or SVG.".into());
    }
    if project
        .links()
        .any(|(id, _)| project.cable_bend(id).is_some())
    {
        warnings.push("Изгибы кабелей не переносятся в Packet Tracer, порты сохраняются. / manual cable bends are not transferred to Packet Tracer; endpoints remain unchanged.".into());
    }
    Ok(json!({"nodes":nodes,"links":links,"warnings":warnings}))
}

/// Render the validated plan for the official app-assisted bridge.
pub struct ScriptPreview {
    pub expression: String,
    pub warnings: Vec<String>,
}

pub fn script(project: &Project) -> Result<String, String> {
    Ok(script_preview(project)?.expression)
}

pub fn script_preview(project: &Project) -> Result<ScriptPreview, String> {
    let mut plan = export_plan(project)?;
    // The autonomous 3650 writer installs a PSU; the legacy bridge does not.
    // Keep the bridge on its previously supported alternatives.
    for n in plan["nodes"].as_array_mut().ok_or("Invalid plan nodes")? {
        if matches!(n["kind"].as_str(), Some("bridge" | "repeater")) {
            return Err(format!("{}: use autonomous PKT for this device", n["name"]));
        }
        if n["config"].get("dns").is_some()
            || n["kind"].as_str() == Some("router") && n["config"].get("dhcp_pools").is_some()
        {
            return Err(format!(
                "{}: use autonomous PKT for DNS or bounded router DHCP",
                n["name"]
            ));
        }
        let models = n["models"].as_array_mut().ok_or("Invalid plan models")?;
        models.retain(|m| m.as_str() != Some("3650-24PS"));
    }
    let warnings = serde_json::from_value(plan["warnings"].clone()).map_err(|e| e.to_string())?;
    Ok(ScriptPreview {
        expression: format!(
            "({BRIDGE})({})",
            serde_json::to_string(&plan).map_err(|e| e.to_string())?
        ),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_access_point_is_not_silently_exported_as_a_bridge() {
        use netlab_topology::{Command, Position};
        let mut project = Project::default();
        project
            .apply(Command::AddModel {
                model: EquipmentModel::WirelessAccessPoint,
                name: "Access Point 01".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap();
        let error = export_plan(&project).unwrap_err();
        assert!(error.contains("wireless access points"));
        assert!(crate::native_pkt::preview(&project).is_err());
    }

    #[test]
    fn unsupported_mobile_clients_are_never_silently_exported_as_pc() {
        use netlab_topology::{Command, Position};
        for model in [EquipmentModel::Laptop, EquipmentModel::Smartphone] {
            let mut project = Project::default();
            project
                .apply(Command::AddModel {
                    model,
                    name: model.name().into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap();
            assert!(
                export_plan(&project)
                    .unwrap_err()
                    .contains("Wi-Fi laptops and smartphones")
            );
            assert!(crate::native_pkt::preview(&project).is_err());
        }
    }

    #[test]
    fn unsupported_live_gateway_is_not_silently_exported() {
        let file =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../practicals/WAN-OptIn.cnl");
        let project = crate::open(&file).unwrap().project;
        assert!(script(&project).is_err());
    }
    #[test]
    fn explicit_phone_export_preserves_proven_cme_number_and_original() {
        use netlab_topology::voip::{ControllerAddress, Extension};
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../practicals/PR8.5-IP-Telephony-2811.cnl");
        let mut project = crate::open(&file).unwrap().project;
        let phone = project
            .nodes()
            .find(|(_, n)| n.name == "IP Phone1")
            .unwrap()
            .0;
        let manual = |number| Config::Phone {
            controller: ControllerAddress::new("192.168.0.2".parse().unwrap()).unwrap(),
            extension: Extension::new(number).unwrap(),
            lesson: Lesson::Sccp,
        };
        project
            .set_running_voip(phone, Some(manual("7000")))
            .unwrap();
        project.copy_running_to_startup(phone).unwrap();
        let saved = project.clone();
        let plan = export_plan(&project).unwrap();
        let exported = plan["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == phone.get())
            .unwrap();
        assert!(exported["config"].get("voip").is_none());
        assert!(exported["startup"].get("voip").is_none());
        assert_eq!(exported["config"]["dhcp_client"], true);
        assert!(
            plan["warnings"][0]
                .as_str()
                .unwrap()
                .contains("same verified number")
        );
        assert!(
            script_preview(&project)
                .unwrap()
                .expression
                .contains("7000")
        );
        assert!(crate::native_pkt::preview(&project).is_ok());
        assert_eq!(project, saved);
        project
            .set_running_voip(phone, Some(manual("7777")))
            .unwrap();
        project.copy_running_to_startup(phone).unwrap();
        assert!(script(&project).unwrap_err().contains("does not match"));
        project
            .set_running_voip(phone, Some(manual("7000")))
            .unwrap();
        project.set_running_dhcp_client(phone, false).unwrap();
        project.copy_running_to_startup(phone).unwrap();
        assert!(script(&project).unwrap_err().contains("requires a DHCP"));
    }
    #[test]
    fn classroom_fixtures_generate_a_real_api_script() {
        for name in ["PR8-VLAN10-20.cnl", "PR8.5-IP-Telephony-2811.cnl"] {
            let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals")
                .join(name);
            let project = crate::open(&file).unwrap().project;
            let out = script(&project).unwrap();
            assert!(out.contains("getLogicalWorkspace"));
            assert!(out.contains("createLink"));
            assert!(out.contains("FastEthernet0/1"));
        }
    }
}
