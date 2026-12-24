//! Experimental, app-assisted Packet Tracer export. The output is JavaScript for
//! Cisco's documented Script Module API, never a fabricated `.pkt` container.
use crate::Project;
use netlab_topology::{EquipmentModel, Medium, Profile};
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
];

/// Generate a self-contained expression for the PT Script Module debug interface.
/// Fail closed on unsupported configuration instead of silently dropping it.
pub fn export_plan(project: &Project) -> Result<Value, String> {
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
        let running = root
            .remove("running")
            .ok_or("Missing running configuration")?;
        let startup = root
            .remove("startup")
            .ok_or("Missing startup configuration")?;
        if running != startup && startup != json!({"disabled_ports":[]}) {
            return Err(format!(
                "{}: divergent startup configuration not supported",
                node.name
            ));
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
    Ok(json!({"nodes":nodes,"links":links}))
}

/// Render the validated plan for the official app-assisted bridge.
pub fn script(project: &Project) -> Result<String, String> {
    let mut plan = export_plan(project)?;
    // The autonomous 3650 writer installs a PSU; the legacy bridge does not.
    // Keep the bridge on its previously supported alternatives.
    for n in plan["nodes"].as_array_mut().ok_or("Invalid plan nodes")? {
        if matches!(n["kind"].as_str(), Some("bridge" | "repeater")) {
            return Err(format!("{}: use autonomous PKT for this device", n["name"]));
        }
        let models = n["models"].as_array_mut().ok_or("Invalid plan models")?;
        models.retain(|m| m.as_str() != Some("3650-24PS"));
    }
    Ok(format!(
        "({BRIDGE})({})",
        serde_json::to_string(&plan).map_err(|e| e.to_string())?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_live_gateway_is_not_silently_exported() {
        let file =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../practicals/WAN-OptIn.cnl");
        let project = crate::open(&file).unwrap().project;
        assert!(script(&project).is_err());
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
