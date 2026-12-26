//! Experimental standalone writer for **own, unprotected** Packet Tracer 8.2.2 networks.
//! The container follows public interoperability documentation: https://github.com/izerhaf7/python-pka-to-xml
//! XML is constructed from NetLab's model; no Cisco code, firmware, templates or resources are bundled.
use crate::{Project, packet_tracer};
use cmac::{Cmac, Mac, digest::InnerInit};
use flate2::{Compression, write::ZlibEncoder};
use netlab_topology::{CopperWiring, Medium, Position};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    net::Ipv4Addr,
    path::Path,
};
use twofish::Twofish;
use twofish::cipher::{InnerIvInit, KeyInit, StreamCipher};

const VERSION: &str = "8.2.2.0400";
#[derive(Deserialize)]
struct Plan {
    nodes: Vec<Node>,
    links: Vec<Link>,
    warnings: Vec<String>,
}
#[derive(Deserialize)]
struct Node {
    id: u64,
    name: String,
    position: Position,
    kind: String,
    models: Vec<String>,
    ports: Vec<Port>,
    declared: Vec<Port>,
    config: Value,
    startup: Value,
}
#[derive(Deserialize)]
struct Port {
    id: u16,
    name: String,
    medium: Medium,
    speed: Option<u32>,
}
#[derive(Deserialize)]
struct Link {
    ends: [(u64, u16); 2],
    medium: Medium,
    wiring: CopperWiring,
}
#[derive(Clone)]
struct NativePort {
    name: String,
    speed: u32,
    mdi_switch: bool,
}
struct Mapping {
    model: &'static str,
    role: &'static str,
    ports: Vec<NativePort>,
    chosen: BTreeMap<u16, usize>,
}

/// A native export preview. Explicit substitutions must be shown before saving.
pub struct Preview {
    pub warnings: Vec<String>,
    bytes: Vec<u8>,
}
impl Preview {
    /// Atomic create-new: never overwrite a destination or leave a partial PKT.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if path
            .extension()
            .and_then(|x| x.to_str())
            .is_none_or(|x| !x.eq_ignore_ascii_case("pkt"))
        {
            return Err("Destination must have .pkt extension".into());
        }
        #[cfg(windows)]
        crate::validate_windows_file(path, true).map_err(|e| e.to_string())?;
        let parent = path
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut f = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
        f.write_all(&self.bytes)
            .and_then(|_| f.as_file().sync_all())
            .map_err(|e| e.to_string())?;
        #[cfg(windows)]
        crate::validate_windows_file(path, true).map_err(|e| e.to_string())?;
        f.persist_noclobber(path).map_err(|e| e.error.to_string())?;
        Ok(())
    }
    pub fn size(&self) -> usize {
        self.bytes.len()
    }
}
fn err(n: &Node, s: &str) -> String {
    format!("{}: {s}", n.name)
}
fn port(name: impl Into<String>, speed: u32, mdi_switch: bool) -> NativePort {
    NativePort {
        name: name.into(),
        speed,
        mdi_switch,
    }
}
fn speed_label(speed: u32) -> &'static str {
    match speed {
        0..=10 => "Ethernet",
        11..=100 => "FastEthernet",
        _ => "GigabitEthernet",
    }
}
fn modular_ports(n: &Node, capacity: usize, kind: &str) -> Vec<NativePort> {
    let mut src = n.declared.iter().collect::<Vec<_>>();
    // Reserve all required ports first if a custom chassis exceeds physical slots.
    src.sort_by_key(|p| (!n.ports.iter().any(|q| q.id == p.id), p.id));
    src.truncate(capacity);
    src.sort_by_key(|p| p.id);
    src.into_iter()
        .enumerate()
        .map(|(i, p)| {
            let speed = p.speed.unwrap_or(1000);
            let name = match kind {
                "router" => format!("{}{i}/0", speed_label(speed)),
                "switch" | "bridge" => format!("{}{i}/1", speed_label(speed)),
                _ => format!("{}{i}", speed_label(speed)),
            };
            port(name, speed, kind != "router")
        })
        .collect()
}
fn map(n: &Node, warnings: &mut Vec<String>) -> Result<Mapping, String> {
    if n.ports.iter().any(|p| p.medium != Medium::Copper) {
        return Err(err(
            n,
            "standalone exporter currently supports only copper data cables",
        ));
    }
    let mut best: Option<((usize, usize, usize, usize), Mapping)> = None;
    for (rank, name) in n.models.iter().enumerate() {
        if name == "3560-24PS" {
            continue;
        }
        let (model, role, ports): (&'static str, &'static str, Vec<NativePort>) = match name
            .as_str()
        {
            "2811" => (
                "2811",
                "Router",
                (0..2)
                    .map(|i| port(format!("FastEthernet0/{i}"), 100, false))
                    .collect(),
            ),
            "2911" => (
                "2911",
                "Router",
                (0..3)
                    .map(|i| port(format!("GigabitEthernet0/{i}"), 1000, false))
                    .collect(),
            ),
            "1941" => (
                "1941",
                "Router",
                (0..2)
                    .map(|i| port(format!("GigabitEthernet0/{i}"), 1000, false))
                    .collect(),
            ),
            "ISR4331" => (
                "ISR4331",
                "Router",
                (0..3)
                    .map(|i| port(format!("GigabitEthernet0/0/{i}"), 1000, false))
                    .collect(),
            ),
            "Router-PT" => ("Router-PT", "Router", modular_ports(n, 10, "router")),
            "2960-24TT" | "3560-24PS" => {
                let model = if name == "2960-24TT" {
                    "2960-24TT"
                } else {
                    "3560-24PS"
                };
                (
                    model,
                    if model == "2960-24TT" {
                        "Switch"
                    } else {
                        "MultiLayerSwitch"
                    },
                    (1..=24)
                        .map(|i| port(format!("FastEthernet0/{i}"), 100, true))
                        .chain((1..=2).map(|i| port(format!("GigabitEthernet0/{i}"), 1000, true)))
                        .collect(),
                )
            }
            "3650-24PS" => (
                "3650-24PS",
                "MultiLayerSwitch",
                (1..=24)
                    .map(|i| port(format!("GigabitEthernet1/0/{i}"), 1000, true))
                    .chain((1..=4).map(|i| port(format!("GigabitEthernet1/1/{i}"), 1000, true)))
                    .collect(),
            ),
            "Switch-PT" => ("Switch-PT", "Switch", modular_ports(n, 10, "switch")),
            "Hub-PT" => ("Hub-PT", "Hub", modular_ports(n, 10, "hub")),
            "Repeater-PT" => ("Repeater-PT", "Repeater", modular_ports(n, 2, "repeater")),
            "Bridge-PT" => ("Bridge-PT", "Bridge", modular_ports(n, 2, "bridge")),
            "7960" => (
                "7960",
                "IpPhone",
                vec![port("Switch", 100, false), port("PC", 100, true)],
            ),
            "PC-PT" | "Server-PT" => {
                let gig = n.declared.iter().any(|p| p.speed.unwrap_or(0) >= 1000);
                let model = if name == "PC-PT" {
                    "PC-PT"
                } else {
                    "Server-PT"
                };
                (
                    model,
                    if model == "PC-PT" { "Pc" } else { "Server" },
                    vec![port(
                        if gig {
                            "GigabitEthernet0"
                        } else {
                            "FastEthernet0"
                        },
                        if gig { 1000 } else { 100 },
                        false,
                    )],
                )
            }
            _ => continue,
        };
        let usable = if model == "3650-24PS" {
            24
        } else {
            ports.len()
        };
        if usable < n.ports.len() {
            continue;
        }
        let mut chosen = BTreeMap::new();
        let mut taken = BTreeSet::new();
        for p in &n.ports {
            if let Some(i) = ports.iter().take(usable).position(|x| {
                x.name == p.name || (role == "IpPhone" && p.name == "Network" && x.name == "Switch")
            }) {
                chosen.insert(p.id, i);
                taken.insert(i);
            }
        }
        let mut required = n.ports.iter().collect::<Vec<_>>();
        required.sort_by_key(|p| std::cmp::Reverse(p.speed.unwrap_or(0)));
        for p in required {
            if chosen.contains_key(&p.id) {
                continue;
            }
            let speed = p.speed.unwrap_or(0);
            let best = ports
                .iter()
                .take(usable)
                .enumerate()
                .filter(|(i, _)| !taken.contains(i))
                .max_by_key(|(i, v)| {
                    (
                        v.speed == speed,
                        v.speed >= speed,
                        std::cmp::Reverse(v.speed),
                        std::cmp::Reverse(*i),
                    )
                });
            if let Some((i, _)) = best {
                chosen.insert(p.id, i);
                taken.insert(i);
            }
        }
        if chosen.len() != n.ports.len() {
            continue;
        }
        let down = n
            .ports
            .iter()
            .filter(|p| p.speed.unwrap_or(0) > ports[chosen[&p.id]].speed)
            .count();
        let mismatch = n
            .ports
            .iter()
            .filter(|p| p.speed.unwrap_or(0) != ports[chosen[&p.id]].speed)
            .count();
        let declared_short = n.declared.len().saturating_sub(usable);
        // Preserve a named first choice when exact; otherwise prefer no speed loss.
        let score = (down, mismatch, declared_short, rank);
        if best.as_ref().is_none_or(|(old, _)| score < *old) {
            best = Some((
                score,
                Mapping {
                    model,
                    role,
                    ports,
                    chosen,
                },
            ));
        }
    }
    let (_, m) = best.ok_or_else(|| err(n, "no standalone model with enough compatible ports"))?;
    if n.models.first().is_some_and(|a| a != m.model) {
        warnings.push(format!("{}: {} → {}", n.name, n.models[0], m.model));
    }
    let available = if m.model == "3650-24PS" {
        24
    } else {
        m.ports.len()
    };
    if n.declared.len() > available {
        warnings.push(format!(
            "{}: only {} of {} declared copper ports are available",
            n.name,
            available,
            n.declared.len()
        ));
    }
    for p in &n.ports {
        let q = &m.ports[m.chosen[&p.id]];
        if q.name != p.name {
            warnings.push(format!("{}: {} → {} ({})", n.name, p.name, q.name, m.model));
        }
        if p.speed.unwrap_or(0) != q.speed {
            warnings.push(format!("{}: {} → {} Mbit/s", n.name, p.name, q.speed));
        }
    }
    Ok(m)
}
fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}
fn get(v: &Value, k: &str, default: &str) -> String {
    v.get(k)
        .filter(|x| !x.is_null())
        .map(text)
        .unwrap_or_else(|| default.to_owned())
}
fn object(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}
fn array(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn mask(v: &Value) -> Result<String, String> {
    let p = v
        .as_u64()
        .filter(|v| *v <= 32)
        .ok_or("invalid IPv4 prefix")?;
    Ok(Ipv4Addr::from(if p == 0 { 0 } else { u32::MAX << (32 - p) }).to_string())
}
fn parse_ip(v: &Value) -> Result<u32, String> {
    v.as_str()
        .ok_or("invalid address")?
        .parse::<Ipv4Addr>()
        .map(u32::from)
        .map_err(|_| "invalid address".into())
}
fn index(k: &str) -> Result<u16, String> {
    k.parse().map_err(|_| "invalid port index".into())
}
fn mapped<'a>(m: &'a Mapping, k: &str) -> Result<&'a NativePort, String> {
    let id = index(k)?;
    m.chosen
        .get(&id)
        .and_then(|&i| m.ports.get(i))
        .ok_or("missing mapped interface".into())
}
fn fields_only(v: &Value, keys: &[&str]) -> Result<(), String> {
    if v.as_object()
        .is_none_or(|o| o.keys().any(|k| !keys.contains(&k.as_str())))
    {
        return Err("unsupported nested configuration".into());
    }
    Ok(())
}
fn disabled(c: &Value, p: u16) -> bool {
    array(&c["disabled_ports"]).any(|v| v.as_u64() == Some(u64::from(p)))
}
fn checked_line(s: &str) -> Result<(), String> {
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return Err("invalid CLI value".into());
    }
    Ok(())
}

// XML writer: tag/attribute names below are compile-time constants. All content is escaped.
struct Xml(String);
impl Xml {
    fn new() -> Self {
        Self("<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_owned())
    }
    fn open(&mut self, k: &str) {
        self.0.push('<');
        self.0.push_str(k);
        self.0.push('>');
    }
    fn close(&mut self, k: &str) {
        self.0.push_str("</");
        self.0.push_str(k);
        self.0.push('>');
    }
    fn escape(&mut self, s: &str) {
        for c in s.chars() {
            match c {
                '&' => self.0.push_str("&amp;"),
                '<' => self.0.push_str("&lt;"),
                '>' => self.0.push_str("&gt;"),
                '"' => self.0.push_str("&quot;"),
                '\'' => self.0.push_str("&apos;"),
                c => self.0.push(c),
            }
        }
    }
    fn tag(&mut self, k: &str, s: impl ToString) {
        self.open(k);
        self.escape(&s.to_string());
        self.close(k);
    }
    fn empty(&mut self, k: &str) {
        self.open(k);
        self.close(k);
    }
    fn attr(&mut self, k: &str, a: &[(&str, &str)], s: &str) {
        self.0.push('<');
        self.0.push_str(k);
        for (n, v) in a {
            self.0.push(' ');
            self.0.push_str(n);
            self.0.push_str("=\"");
            self.escape(v);
            self.0.push('"');
        }
        self.0.push('>');
        self.escape(s);
        self.close(k);
    }
    fn kv(&mut self, fields: &[(&str, &str)]) {
        for (k, v) in fields {
            self.tag(k, *v);
        }
    }
}
fn uid(i: u64) -> String {
    format!("{{00000000-0000-4000-8000-{i:012x}}}")
}
fn refid(i: u64) -> String {
    format!("save-ref-id:{i}")
}
fn phys_path(ids: &[u64]) -> String {
    ids.iter().map(|i| uid(*i)).collect::<Vec<_>>().join(",")
}
fn module(x: &mut Xml, kind: &str, model: &str) {
    x.open("MODULE");
    x.kv(&[("TYPE", kind), ("MODEL", model)]);
}
fn slot(x: &mut Xml, kind: &str) {
    x.open("SLOT");
    x.tag("TYPE", kind);
}
fn empty_slot(x: &mut Xml, kind: &str) {
    slot(x, kind);
    x.close("SLOT");
}
fn write_port(x: &mut Xml, n: &Node, m: &Mapping, i: usize, idx: usize) -> Result<(), String> {
    let port = &m.ports[i];
    let src = m.chosen.iter().find_map(|(k, v)| (*v == i).then_some(*k));
    let c = &n.config;
    let ip = if m.role == "Router" {
        src.and_then(|k| c["interface_ipv4"].get(k.to_string()))
    } else if (m.role == "Pc" || m.role == "Server") && i == 0 {
        c.get("host_ipv4")
    } else {
        None
    };
    let mac = format!(
        "02{:02X}.{:04X}.{:04X}",
        (idx >> 16) & 255,
        idx & 65535,
        i + 1
    );
    x.open("PORT");
    x.kv(&[
        (
            "TYPE",
            match port.speed {
                0..=10 => "eCopperEthernet",
                11..=100 => "eCopperFastEthernet",
                _ => "eCopperGigabitEthernet",
            },
        ),
        (
            "POWER",
            if src.is_some_and(|p| disabled(c, p)) {
                "false"
            } else {
                "true"
            },
        ),
        ("MEDIATYPE", "0"),
        ("PINS", if port.mdi_switch { "true" } else { "false" }),
        (
            "FULLDUPLEX",
            if matches!(m.role, "Hub" | "Repeater") {
                "false"
            } else {
                "true"
            },
        ),
        ("AUTONEGOTIATEBANDWIDTH", "true"),
        ("AUTONEGOTIATEDUPLEX", "true"),
        ("MACADDRESS", &mac),
        ("BIA", &mac),
        ("CLOCKRATE", "2000000"),
        ("CLOCKRATEFLAG", "false"),
        ("DESCRIPTION", ""),
        ("CHANNEL", "0"),
        ("CHANNEL5GHZ", "0"),
        ("COVERAGERANGE", "0"),
        ("SAVED_FULLDUPLEX", "false"),
        ("UP_METHOD", "5"),
    ]);
    x.tag("BANDWIDTH", port.speed * 1000);
    if matches!(m.role, "Router" | "Pc" | "Server") {
        let (ip_addr, subnet) = if let Some(v) = ip {
            (get(v, "address", ""), mask(&v["prefix"])?)
        } else {
            (String::new(), String::new())
        };
        x.kv(&[
            ("IP", &ip_addr),
            ("SUBNET", &subnet),
            ("PORT_GATEWAY", &get(c, "host_gateway", "")),
            ("PORT_DNS", &get(c, "host_dns", "")),
            (
                "PORT_DHCP_ENABLE",
                if c["dhcp_client"].as_bool() == Some(true) {
                    "true"
                } else {
                    "false"
                },
            ),
            ("IPV6_ENABLED", "false"),
            ("DHCP_SERVER_IP", "0.0.0.0"),
        ]);
    }
    x.close("PORT");
    Ok(())
}
fn write_modular(
    x: &mut Xml,
    n: &Node,
    m: &Mapping,
    idx: usize,
    slot_kind: &str,
    prefix: &str,
    count: usize,
) -> Result<(), String> {
    for i in 0..count {
        slot(x, slot_kind);
        if let Some(p) = m.ports.get(i) {
            let suffix = match p.speed {
                0..=10 => "CE",
                11..=100 => "CFE",
                _ => "CGE",
            };
            module(x, slot_kind, &format!("{prefix}{suffix}"));
            write_port(x, n, m, i, idx)?;
            x.close("MODULE");
        }
        x.close("SLOT");
    }
    Ok(())
}
fn write_modules(x: &mut Xml, n: &Node, m: &Mapping, idx: usize) -> Result<(), String> {
    module(x, "eNonRemovableModule", "");
    match m.role {
        "Router" if m.model == "Router-PT" => {
            write_modular(x, n, m, idx, "ePtRouterModule", "PT-ROUTER-NM-1", 10)?;
        }
        "Router" => {
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            if m.model == "ISR4331" {
                slot(x, "eNonRemovableInterfaceCard");
                module(x, "eNonRemovableInterfaceCard", "ISR4331-BUILTIN");
                for _ in 0..2 {
                    empty_slot(x, "eSfpModule");
                }
                for i in 0..m.ports.len() {
                    write_port(x, n, m, i, idx)?;
                }
                x.close("MODULE");
                x.close("SLOT");
                for _ in 0..2 {
                    empty_slot(x, "eInterfaceCard");
                }
            } else {
                for _ in 0..if m.model == "1941" { 2 } else { 4 } {
                    empty_slot(x, "eInterfaceCard");
                }
                for i in 0..m.ports.len() {
                    write_port(x, n, m, i, idx)?;
                }
            }
            x.close("MODULE");
            x.close("SLOT");
            if m.model == "2811" {
                empty_slot(x, "eNetworkModule");
            }
        }
        "Switch" if m.model == "Switch-PT" => {
            write_modular(x, n, m, idx, "ePtSwitchModule", "PT-SWITCH-NM-1", 10)?;
        }
        "Switch" | "MultiLayerSwitch" if m.model == "3650-24PS" => {
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            x.close("MODULE");
            x.close("SLOT");
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            for (name, start, end) in [("C3650-BUILTIN", 0, 24), ("C3650-SFP-BUILTIN", 24, 28)] {
                slot(x, "eNonRemovableInterfaceCard");
                module(x, "eNonRemovableInterfaceCard", name);
                for i in start..end {
                    write_port(x, n, m, i, idx)?;
                }
                x.close("MODULE");
                x.close("SLOT");
            }
            x.close("MODULE");
            x.close("SLOT");
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            for _ in 0..4 {
                empty_slot(x, "eSfpModule");
            }
            slot(x, "ePtSwitchModule");
            module(x, "ePtSwitchModule", "AC-POWER-SUPPLY");
            x.close("MODULE");
            x.close("SLOT");
            empty_slot(x, "ePtSwitchModule");
            x.close("MODULE");
            x.close("SLOT");
        }
        "Switch" | "MultiLayerSwitch" => {
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            for i in 0..m.ports.len() {
                write_port(x, n, m, i, idx)?;
            }
            x.close("MODULE");
            x.close("SLOT");
        }
        "Bridge" => {
            write_modular(x, n, m, idx, "ePtSwitchModule", "PT-SWITCH-NM-1", 2)?;
        }
        "Hub" => {
            write_modular(x, n, m, idx, "ePtRepeaterModule", "PT-REPEATER-NM-1", 10)?;
        }
        "Repeater" => {
            write_modular(x, n, m, idx, "ePtRepeaterModule", "PT-REPEATER-NM-1", 2)?;
        }
        "IpPhone" => {
            slot(x, "eNonRemovableModule");
            module(x, "eNonRemovableModule", "");
            slot(x, "eIpPhonePowerAdapter");
            module(x, "eIpPhonePowerAdapter", "IP_PHONE_POWER_ADAPTER");
            x.close("MODULE");
            x.close("SLOT");
            for i in 0..m.ports.len() {
                write_port(x, n, m, i, idx)?;
            }
            x.close("MODULE");
            x.close("SLOT");
        }
        _ => {
            slot(x, "ePtHostModule");
            module(
                x,
                "ePtHostModule",
                if m.ports[0].speed == 1000 {
                    "PT-HOST-NM-1CGE"
                } else {
                    "PT-HOST-NM-1CFE"
                },
            );
            write_port(x, n, m, 0, idx)?;
            x.close("MODULE");
            x.close("SLOT");
            if m.role == "Server" {
                empty_slot(x, "ePtHostModule");
            } else {
                slot(x, "eNonRemovableModule");
                module(x, "eNonRemovableModule", "");
                empty_slot(x, "eTrs35");
                empty_slot(x, "eTrs35");
                x.close("MODULE");
                x.close("SLOT");
            }
        }
    }
    x.close("MODULE");
    Ok(())
}
fn add_dhcp_exclusion(lines: &mut Vec<String>, from: Ipv4Addr, to: Ipv4Addr) {
    lines.push(if from == to {
        format!("ip dhcp excluded-address {from}")
    } else {
        format!("ip dhcp excluded-address {from} {to}")
    });
}
fn ios_config(n: &Node, m: &Mapping) -> Result<Vec<String>, String> {
    let c = &n.config;
    let name = get(
        c,
        "device_hostname",
        if m.role == "Router" {
            "Router"
        } else {
            "Switch"
        },
    );
    checked_line(&name)?;
    let mut lines = vec![
        "!".into(),
        format!(
            "version {}",
            match m.model {
                "2811" => "12.4",
                "2911" | "1941" => "15.1",
                "ISR4331" => "16.6.4",
                "3650-24PS" => "16.3.2",
                "Switch-PT" => "12.1",
                _ => "12.2",
            }
        ),
        format!("hostname {name}"),
        "!".into(),
    ];
    if m.role == "Router" {
        lines.push("ip cef".into());
    }
    let v = &c["switch_vlan"];
    if !v.is_null() {
        fields_only(v, &["registry", "ports", "voice_ports"])?;
    }
    if !c["router_dhcp"].is_null() {
        fields_only(&c["router_dhcp"], &["pools", "exclusions", "reservations"])?;
        if array(&c["router_dhcp"]["reservations"]).next().is_some() {
            return Err(err(n, "DHCP reservations unsupported"));
        }
        let router: netlab_topology::RouterDhcp =
            serde_json::from_value(c["router_dhcp"].clone()).map_err(|e| err(n, &e.to_string()))?;
        for (k, p) in router.pools() {
            checked_line(k)?;
            lines.push(format!("ip dhcp pool {k}"));
            lines.push(format!(
                " network {} {}",
                p.network,
                mask(&Value::from(p.prefix))?
            ));
            for (value, command) in [
                (p.gateway, "default-router"),
                (p.dns, "dns-server"),
                (p.tftp_server, "option 150 ip"),
            ] {
                if let Some(value) = value {
                    lines.push(format!(" {command} {value}"));
                }
            }
            lines.push("!".into());
            for value in [p.gateway, p.dns].into_iter().flatten() {
                let bits = u32::MAX << (32 - p.prefix);
                if u32::from(value) & bits == u32::from(p.network) {
                    add_dhcp_exclusion(&mut lines, value, value);
                }
            }
        }
        for e in router.exclusions() {
            add_dhcp_exclusion(&mut lines, *e.start(), *e.end());
        }
    }
    if m.role == "Router" {
        let mut subnets = Vec::new();
        for (key, p) in object(&c["dhcp_pools"]) {
            let pool: netlab_topology::DhcpPool =
                serde_json::from_value(p.clone()).map_err(|e| err(n, &e.to_string()))?;
            if array(&p["reservations"]).next().is_some() {
                return Err(err(n, "DHCP reservations unsupported"));
            }
            let interface = &c["interface_ipv4"][key];
            let prefix = pool.prefix();
            let bits = u32::MAX << (32 - prefix);
            let network = u32::from(pool.network());
            if !c["router_dhcp"].is_null()
                || interface["prefix"].as_u64() != Some(u64::from(prefix))
                || parse_ip(&interface["address"])? & bits != network
                || mapped(m, key)?.name.is_empty()
                || subnets
                    .iter()
                    .any(|&(old, old_bits)| network & (bits & old_bits) == old & (bits & old_bits))
            {
                return Err(err(
                    n,
                    "legacy DHCP pool requires an exclusive matching router interface",
                ));
            }
            subnets.push((network, bits));
            let start = u32::from(pool.start());
            let end = start + pool.slots() - 1;
            let broadcast = network | !bits;
            lines.push(format!("ip dhcp pool netlab-port-{key}"));
            lines.push(format!(
                " network {} {}",
                pool.network(),
                mask(&Value::from(prefix))?
            ));
            for (value, command) in [
                (pool.gateway(), "default-router"),
                (pool.dns(), "dns-server"),
                (pool.tftp_server(), "option 150 ip"),
            ] {
                if let Some(value) = value {
                    lines.push(format!(" {command} {value}"));
                }
            }
            lines.push("!".into());
            if start > network + 1 {
                add_dhcp_exclusion(
                    &mut lines,
                    Ipv4Addr::from(network + 1),
                    Ipv4Addr::from(start - 1),
                );
            }
            if end < broadcast - 1 {
                add_dhcp_exclusion(
                    &mut lines,
                    Ipv4Addr::from(end + 1),
                    Ipv4Addr::from(broadcast - 1),
                );
            }
            for e in pool.exclusions() {
                add_dhcp_exclusion(&mut lines, *e.start(), *e.end());
            }
            for value in [pool.gateway(), pool.dns()].into_iter().flatten() {
                if (start..=end).contains(&u32::from(value)) {
                    add_dhcp_exclusion(&mut lines, value, value);
                }
            }
        }
    }
    for (i, p) in m.ports.iter().enumerate() {
        lines.push(format!("interface {}", p.name));
        if let Some(k) = m.chosen.iter().find_map(|(k, x)| (*x == i).then_some(*k)) {
            let key = k.to_string();
            if let Some(l) = c["interface_ipv4"].get(&key) {
                lines.push(format!(
                    " ip address {} {}",
                    text(&l["address"]),
                    mask(&l["prefix"])?
                ));
            }
            if let Some(l) = c["dhcp_relay"].get(&key) {
                fields_only(l, &["server"])?;
                lines.push(format!(" ip helper-address {}", text(&l["server"])));
            }
            if let Some(z) = v["ports"].get(&key) {
                if let Some(a) = z.get("Access") {
                    fields_only(a, &["id"])?;
                    lines.push(format!(" switchport access vlan {}", text(&a["id"])));
                    lines.push(" switchport mode access".into());
                } else if let Some(a) = z.get("Trunk") {
                    fields_only(a, &["allowed", "native"])?;
                    if let Some(t) = a["allowed"].get("Only") {
                        lines.push(format!(
                            " switchport trunk allowed vlan {}",
                            array(t).map(text).collect::<Vec<_>>().join(",")
                        ));
                    } else if a["allowed"].as_str() != Some("All") {
                        return Err(err(n, "unsupported VLAN policy"));
                    }
                    lines.push(format!(
                        " switchport trunk native vlan {}",
                        text(&a["native"])
                    ));
                    lines.push(" switchport mode trunk".into());
                } else {
                    return Err(err(n, "unsupported switch port mode"));
                }
            }
            if let Some(z) = v["voice_ports"].get(&key) {
                lines.push(" switchport mode access".into());
                lines.push(format!(" switchport voice vlan {}", text(z)));
            }
            if disabled(c, k) {
                lines.push(" shutdown".into());
            } else {
                lines.push(" no shutdown".into());
            }
        }
        lines.push("!".into());
    }
    for r in array(&c["static_routes"]) {
        fields_only(r, &["destination", "next_hop"])?;
        if r["next_hop"].as_str().is_none() {
            return Err(err(n, "route without next hop"));
        }
        lines.push(format!(
            "ip route {} {} {}",
            text(&r["destination"]["address"]),
            mask(&r["destination"]["prefix"])?,
            text(&r["next_hop"])
        ));
    }
    if let Some(v) = c.get("voip") {
        fields_only(v, &["role", "settings"])?;
        let settings = &v["settings"];
        fields_only(
            settings,
            &[
                "source",
                "port",
                "max_ephones",
                "max_dn",
                "auto_assign",
                "numbers",
                "peers",
            ],
        )?;
        for p in array(&settings["peers"]) {
            fields_only(&p[1], &["pattern", "target"])?;
            lines.extend([
                format!("dial-peer voice {} voip", text(&p[0])),
                format!(" destination-pattern {}", text(&p[1]["pattern"])),
                format!(" session target ipv4:{}", text(&p[1]["target"])),
                "!".into(),
            ]);
        }
        lines.extend([
            "telephony-service".into(),
            format!(" max-ephones {}", text(&settings["max_ephones"])),
            format!(" max-dn {}", text(&settings["max_dn"])),
            format!(
                " ip source-address {} port {}",
                text(&settings["source"]),
                text(&settings["port"])
            ),
        ]);
        if let Some(a) = settings.get("auto_assign").filter(|a| !a.is_null()) {
            lines.push(format!(" auto assign {} to {}", text(&a[0]), text(&a[1])));
        }
        lines.push("!".into());
        for d in array(&settings["numbers"]) {
            lines.extend([
                format!("ephone-dn {}", text(&d[0])),
                format!(" number {}", text(&d[1])),
                "!".into(),
            ]);
        }
    }
    lines.push("end".into());
    for l in &lines {
        checked_line(l)?;
    }
    Ok(lines)
}
fn dns_server(x: &mut Xml, n: &Node) -> Result<(), String> {
    let c = &n.config["dns"];
    if c.is_null() {
        return Ok(());
    }
    let config: netlab_topology::DnsConfig =
        serde_json::from_value(c.clone()).map_err(|e| err(n, &e.to_string()))?;
    if config.zone.has_ipv6() || config.zone.has_aliases() || config.zone.has_extra_records() {
        return Err(err(n, "native DNS export supports IPv4 A records only"));
    }
    x.open("DNS_SERVER");
    x.tag("ENABLED", u8::from(config.enabled));
    x.open("NAMESERVER-DATABASE");
    for (name, record) in config.zone.iter() {
        x.open("RESOURCE-RECORD");
        x.tag("TYPE", "A-REC");
        x.tag("NAME", name.as_str());
        x.tag("TTL", record.ttl);
        x.tag("IPADDRESS", record.address);
        x.close("RESOURCE-RECORD");
    }
    x.close("NAMESERVER-DATABASE");
    x.close("DNS_SERVER");
    Ok(())
}
fn dhcp_server(x: &mut Xml, n: &Node, m: &Mapping) -> Result<(), String> {
    let c = &n.config;
    if c["dhcp_pools"].is_null() {
        return Ok(());
    }
    if m.role != "Server" {
        return Err(err(n, "server DHCP pools on non-server"));
    }
    x.open("DHCP_SERVERS");
    x.open("ASSOCIATED_PORTS");
    for (k, v) in object(&c["dhcp_pools"]) {
        fields_only(
            v,
            &[
                "start",
                "slots",
                "prefix",
                "gateway",
                "dns",
                "exclusions",
                "tftp_server",
                "reservations",
            ],
        )?;
        if array(&v["exclusions"]).next().is_some() || array(&v["reservations"]).next().is_some() {
            return Err(err(n, "DHCP exclusions/reservations unsupported"));
        }
        let first = parse_ip(&v["start"])?;
        let slots = v["slots"]
            .as_u64()
            .filter(|i| *i > 0 && *i <= u32::MAX as u64)
            .ok_or("invalid DHCP capacity")? as u32;
        let end = first.checked_add(slots - 1).ok_or("DHCP range overflow")?;
        let subnet = mask(&v["prefix"])?;
        let network = first & u32::from(subnet.parse::<Ipv4Addr>().map_err(|_| "invalid mask")?);
        x.open("ASSOCIATED_PORT");
        x.tag("NAME", &mapped(m, k)?.name);
        x.open("DHCP_SERVER");
        x.tag("ENABLED", 1);
        x.open("POOLS");
        x.open("POOL");
        x.kv(&[
            ("NAME", "serverPool"),
            ("NETWORK", &Ipv4Addr::from(network).to_string()),
            ("MASK", &subnet),
            ("DEFAULT_ROUTER", &get(v, "gateway", "0.0.0.0")),
            ("TFTP_ADDRESS", &get(v, "tftp_server", "0.0.0.0")),
            ("START_IP", &Ipv4Addr::from(first).to_string()),
            ("END_IP", &Ipv4Addr::from(end).to_string()),
            ("DNS_SERVER", &get(v, "dns", "0.0.0.0")),
            ("DOMAIN_NAME", ""),
            ("LEASE_TIME", "86400000"),
            ("WLC_ADDRESS", "0.0.0.0"),
        ]);
        x.tag("MAX_USERS", slots);
        x.empty("DHCP_POOL_LEASES");
        x.close("POOL");
        x.close("POOLS");
        x.empty("DHCP_RESERVATIONS");
        x.empty("AUTOCONFIG");
        x.close("DHCP_SERVER");
        x.close("ASSOCIATED_PORT");
    }
    x.close("ASSOCIATED_PORTS");
    x.close("DHCP_SERVERS");
    Ok(())
}
// The 2811 reader needs a virtual flash entry referring to its own built-in
// simulator command set. This is a metadata pointer, not an IOS image.
fn router_boot_metadata(x: &mut Xml, ident: u64, m: &Mapping) {
    let (entry, command, capacity, reg) = match m.model {
        "2911" => (
            "c2900-universalk9-mz.SPA.151-4.M4.bin",
            "2900_universal_base_15.1",
            "255744000",
            "8450",
        ),
        "1941" => (
            "c1900-universalk9-mz.SPA.151-4.M4.bin",
            "1900_universal_base_15.1",
            "255744000",
            "8450",
        ),
        "ISR4331" => (
            "isr4300-universalk9.16.06.04.SPA.bin",
            "4331_universal_security_16.6.4",
            "3249049600",
            "8450",
        ),
        "Router-PT" => ("pt1000-i-mz.122-28.bin", "pt_12.2", "64016384", "8450"),
        "3560-24PS" => (
            "c3560-advipservicesk9-mz.122-37.SE1.bin",
            "3560_advip_12.2",
            "64016384",
            "8450",
        ),
        "3650-24PS" => (
            "cat3k_caa-universalk9.16.03.02.SPA.bin",
            "3650_daneli_16.3.2",
            "1539575808",
            "8450",
        ),
        "Switch-PT" => (
            "pt3000-i6q4l2-mz.121-22.EA4.bin",
            "pt_12.1_EA4",
            "64016384",
            "15",
        ),
        _ => (
            "c2800nm-advipservicesk9-mz.124-15.T1.bin",
            "2800_advip_12.4",
            "64016384",
            "8450",
        ),
    };
    x.tag("CURRENT_COMMAND_SET", command);
    x.open("FILE_MANAGER");
    x.0.push_str(r#"<FILE class="CDirectory">"#);
    x.kv(&[
        ("FILE_NUMBER", "0"),
        ("NAME", ""),
        ("DATE_TIME", "0"),
        ("PERMISSION", "6"),
        ("FILE_CONTENT", ""),
    ]);
    x.open("FILES");
    x.0.push_str(r#"<FILE class="CFileSystem">"#);
    x.kv(&[
        ("FILE_NUMBER", "0"),
        ("NAME", "flash:"),
        ("DATE_TIME", "0"),
        ("PERMISSION", "6"),
        ("FILE_CONTENT", ""),
    ]);
    x.open("FILES");
    x.0.push_str(r#"<FILE class="CFile">"#);
    x.kv(&[
        ("FILE_NUMBER", "1"),
        ("NAME", entry),
        ("DATE_TIME", "0"),
        ("PERMISSION", "6"),
    ]);
    x.0.push_str(r#"<FILE_CONTENT class="CIosFileContent">"#);
    x.kv(&[("DEVICE_TYPE", m.role), ("SET_NAME", command)]);
    x.close("FILE_CONTENT");
    x.close("FILE");
    x.close("FILES");
    x.kv(&[("FILE_COUNTER", "1"), ("CAPACITY", capacity)]);
    x.close("FILE");
    x.close("FILES");
    x.close("FILE");
    x.close("FILE_MANAGER");
    x.kv(&[
        ("CONFIG_REGISTER", reg),
        ("NEXT_CONFIG_REGISTER", reg),
        ("CURRENT_BOOT_FILE", &format!("flash:/{entry}")),
        ("CONFIG_BOOT_FILES", ""),
        ("BUILD_IN_ADDR", &format!("02AA.0000.{ident:04X}")),
        ("BIOS_VERSION", ""),
    ]);
    x.empty("SECURITY");
    // Empty ALGORITHM_SETTINGS makes Packet Tracer 8.2.2 load zero TCP limits.
    // ICMP still works but SCCP registration cannot establish a session.
    x.open("ALGORITHM_SETTINGS");
    x.kv(&[
        ("USE_GLOBAL", "true"),
        ("CBAC_HALF_OPEN_SESSION_MULTIPLIER", "1"),
        ("TCP_MAX_CONNECTING_SESSIONS", "100"),
        ("TCP_MAX_OPENED_SESSIONS", "1000"),
        ("INTERFACE_QUEUE_SIZE", "10"),
        ("STORM_CONTROL_MULTIPLIER", "10"),
        ("TCP_MAX_RETRANSMISSION_TIMEOUT", "1000"),
    ]);
    x.close("ALGORITHM_SETTINGS");
    x.tag("SCP_SERVER_ENABLED", "false");
}
fn write_device(
    x: &mut Xml,
    n: &Node,
    m: &Mapping,
    idx: usize,
    rack_id: u64,
) -> Result<(), String> {
    let ident = idx as u64 + 1;
    x.open("DEVICE");
    x.open("ENGINE");
    x.attr("TYPE", &[("model", m.model), ("customModel", "")], m.role);
    x.kv(&[("NAME", &n.name), ("POWER", "true"), ("DESCRIPTION", "")]);
    write_modules(x, n, m, idx + 1)?;
    x.kv(&[
        ("CUSTOM_VARS", "AAAAAA=="),
        ("CUSTOM_INTERFACE", ""),
        ("SYS_CONTACT", ""),
        ("SYS_LOCATION", ""),
    ]);
    x.open("COORD_SETTINGS");
    x.tag("X_COORD", n.position.x);
    x.tag("Y_COORD", n.position.y);
    x.tag("Z_COORD", 0);
    x.close("COORD_SETTINGS");
    x.kv(&[
        ("SERIALNUMBER", &format!("NETLAB{ident:06}")),
        ("EXT_ATTRIBUTES", ""),
        ("USB_PORT_COUNT", if m.role == "Pc" { "2" } else { "0" }),
        ("TEMPLATE_CREATION_TIME", "0"),
        ("STARTTIME", "0"),
        ("STARTSIMTIME", "0"),
    ]);
    x.empty("USER_APPS");
    x.kv(&[
        ("SAVE_REF_ID", &refid(n.id)),
        (
            "SYS_NAME",
            if m.role == "Router" {
                "Router"
            } else if m.role == "IpPhone" {
                "IP Phone"
            } else {
                ""
            },
        ),
    ]);
    let c = &n.config;
    if matches!(m.role, "Router" | "Switch" | "MultiLayerSwitch") {
        let lines = ios_config(n, m)?;
        for tag in ["RUNNINGCONFIG", "STARTUPCONFIG"] {
            x.open(tag);
            if tag == "RUNNINGCONFIG" || n.startup != serde_json::json!({"disabled_ports":[]}) {
                for l in &lines {
                    x.tag("LINE", l);
                }
            }
            x.close(tag);
        }
        if m.role == "Router" || matches!(m.model, "3560-24PS" | "3650-24PS" | "Switch-PT") {
            router_boot_metadata(x, ident, m);
        }
        x.open("VLANS");
        let mut vlans = [
            ("1".to_owned(), "default".to_owned()),
            ("1002".to_owned(), "fddi-default".to_owned()),
            ("1003".to_owned(), "token-ring-default".to_owned()),
            ("1004".to_owned(), "fddinet-default".to_owned()),
            ("1005".to_owned(), "trnet-default".to_owned()),
        ]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
        for (k, v) in object(&c["switch_vlan"]["registry"]) {
            vlans.insert(k.clone(), text(v));
        }
        for (k, v) in &vlans {
            x.attr("VLAN", &[("rspan", "0"), ("number", k), ("name", v)], "");
        }
        x.close("VLANS");
        if matches!(m.role, "Router" | "MultiLayerSwitch") {
            for tag in ["VTP", "SIG_IPSPROCESS", "CELLULAR_CLIENT_MANAGER", "NDV6"] {
                x.empty(tag);
            }
        }
    } else if matches!(m.role, "IpPhone" | "Bridge") {
        x.empty("RUNNINGCONFIG");
        x.empty("STARTUPCONFIG");
        x.tag("BUILD_IN_ADDR", format!("02AA.0000.{ident:04X}"));
        x.empty("BIOS_VERSION");
        x.open("VLANS");
        for (k, v) in [
            ("1", "default"),
            ("1002", "fddi-default"),
            ("1003", "token-ring-default"),
            ("1004", "fddinet-default"),
            ("1005", "trnet-default"),
        ] {
            x.attr("VLAN", &[("rspan", "0"), ("number", k), ("name", v)], "");
        }
        x.close("VLANS");
    } else if matches!(m.role, "Pc" | "Server") {
        x.tag("GATEWAY", get(c, "host_gateway", ""));
        x.open("DNS_CLIENT");
        x.tag("SERVER_IP", get(c, "host_dns", ""));
        x.empty("SERVER_IPV6");
        x.close("DNS_CLIENT");
        x.open("DHCP_CLIENT");
        x.empty("PORT_DATA_MAP");
        x.close("DHCP_CLIENT");
        dns_server(x, n)?;
        dhcp_server(x, n, m)?;
    }
    x.close("ENGINE");
    x.open("WORKSPACE");
    x.open("LOGICAL");
    x.tag("X", n.position.x);
    x.tag("Y", n.position.y);
    x.kv(&[
        ("DEVCLUSTERID", "1-1"),
        ("CUSTOM_IMAGE_LOGICAL", ""),
        ("CUSTOM_IMAGE_PHYSICAL", ""),
    ]);
    x.tag("MEM_ADDR", 10000 + ident);
    x.tag("DEV_ADDR", 20000 + ident);
    x.close("LOGICAL");
    let router = m.role == "Router";
    let path = if router {
        vec![1, 2, 3, 4, rack_id, 100 + ident]
    } else {
        vec![1, 2, 3, 100 + ident]
    };
    x.tag("PHYSICAL", phys_path(&path));
    x.open("PHYSICAL_CPUR");
    x.tag("X_PN", n.position.x as f64 / 2000.);
    x.tag("Y_PN", n.position.y as f64 / 4000.);
    x.tag("X", if router { 4 } else { n.position.x / 2 });
    x.tag("Y", if router { 0 } else { n.position.y / 2 });
    x.kv(&[
        ("SLOT", "0"),
        ("SUBSLOT", "0"),
        (
            "PARENT_PATH",
            &phys_path(if router { &[1, 2, 3, 4] } else { &[1, 2, 3] }),
        ),
        ("CONTAINER_ID", &uid(if router { rack_id } else { 3 })),
    ]);
    x.close("PHYSICAL_CPUR");
    x.close("WORKSPACE");
    x.close("DEVICE");
    Ok(())
}
struct Phys {
    id: u64,
    typ: u8,
    name: String,
    x: i32,
    y: i32,
    w: String,
    h: String,
    d: String,
    scale: String,
}
fn physical(x: &mut Xml, p: &Phys, children: impl FnOnce(&mut Xml)) {
    x.open("NODE");
    x.tag("X", p.x);
    x.tag("Y", p.y);
    x.tag("TYPE", p.typ);
    x.tag("NAME", &p.name);
    x.kv(&[
        ("SX", &p.scale),
        ("SY", &p.scale),
        ("W", &p.w),
        ("H", &p.h),
        ("D", &p.d),
        ("PATH", ""),
    ]);
    x.open("CHILDREN");
    children(x);
    x.close("CHILDREN");
    x.kv(&[
        ("MANUAL_SCALING", "false"),
        ("SCALED_PIXMAP_WIDTH", "0"),
        ("SCALED_PIXMAP_HEIGHT", "0"),
        ("INIT_WIDTH", &p.w),
        ("INIT_HEIGHT", &p.h),
        ("INIT_DEPTH", &p.d),
        ("INIT_SX", &p.scale),
        ("INIT_SY", &p.scale),
        ("INIT_SZ", &p.scale),
        ("BG_TILED", "false"),
        ("CUSTOM_IMAGE_WIDTH", "-1"),
        ("CUSTOM_IMAGE_HEIGHT", "-1"),
        ("SCALE_FACTOR", "1"),
        ("UUID_STR", &uid(p.id)),
        ("SLOT", "0"),
        ("SUB_SLOT", "0"),
    ]);
    if p.typ != 6 {
        x.open("ENVIRONMENT");
        x.kv(&[
            ("TIME_IN_SECONDS", "0"),
            ("TIME_MULTIPLIER", "1"),
            ("SIM_TIME_SETTING", "0"),
            ("REAL_TIME_SETTING", "0"),
            ("SIM_TIME_COMBO", "0"),
            ("REAL_TIME_COMBO", "0"),
            ("SHOW_NOTES", "false"),
            ("NOTES", ""),
        ]);
        x.empty("KEYFRAMES");
        x.empty("ENVIRONMENT_OPTIONS");
        x.close("ENVIRONMENT");
    }
    x.close("NODE");
}
fn write_xml(plan: &Plan, mappings: &BTreeMap<u64, Mapping>) -> Result<String, String> {
    let mut x = Xml::new();
    x.open("PACKETTRACER5");
    x.tag("VERSION", VERSION);
    x.empty("PIXMAPBANK");
    x.empty("MOVIEBANK");
    x.open("NETWORK");
    x.open("DEVICES");
    // Separate router racks avoid overlaps and shared-rack power allocation failures.
    let router_racks = plan
        .nodes
        .iter()
        .filter(|n| mappings[&n.id].role == "Router")
        .enumerate()
        .map(|(i, n)| (n.id, if i == 0 { 5 } else { 10000 + i as u64 }))
        .collect::<BTreeMap<_, _>>();
    for (i, n) in plan.nodes.iter().enumerate() {
        write_device(
            &mut x,
            n,
            &mappings[&n.id],
            i,
            router_racks.get(&n.id).copied().unwrap_or(5),
        )?;
    }
    x.close("DEVICES");
    x.open("LINKS");
    for l in &plan.links {
        if l.medium != Medium::Copper {
            return Err("standalone export currently supports only copper".into());
        }
        let [(a, ap), (b, bp)] = l.ends;
        let am = mappings.get(&a).ok_or("missing link endpoint")?;
        let bm = mappings.get(&b).ok_or("missing link endpoint")?;
        let ai = *am.chosen.get(&ap).ok_or("missing link port")?;
        let bi = *bm.chosen.get(&bp).ok_or("missing link port")?;
        let pa = &am.ports[ai];
        let pb = &bm.ports[bi];
        let idxa = plan
            .nodes
            .iter()
            .position(|n| n.id == a)
            .ok_or("missing node")?
            + 1;
        let idxb = plan
            .nodes
            .iter()
            .position(|n| n.id == b)
            .ok_or("missing node")?
            + 1;
        let cross = match l.wiring {
            CopperWiring::Auto => pa.mdi_switch == pb.mdi_switch,
            CopperWiring::Crossover => true,
            CopperWiring::StraightThrough => false,
        };
        x.open("LINK");
        x.tag("TYPE", "eCopper");
        x.open("CABLE");
        x.kv(&[
            ("LENGTH", "1"),
            ("FUNCTIONAL", "true"),
            ("FROM", &refid(a)),
            ("PORT", &pa.name),
            ("TO", &refid(b)),
            ("PORT", &pb.name),
        ]);
        x.tag("FROM_DEVICE_MEM_ADDR", 20000 + idxa);
        x.tag("TO_DEVICE_MEM_ADDR", 20000 + idxb);
        x.tag("FROM_PORT_MEM_ADDR", 30000 + idxa * 128 + ai);
        x.tag("TO_PORT_MEM_ADDR", 30000 + idxb * 128 + bi);
        x.kv(&[
            ("GEO_VIEW_COLOR", "#f7990d"),
            ("IS_MANAGED_IN_RACK_VIEW", "false"),
            (
                "TYPE",
                if cross {
                    "eCrossOver"
                } else {
                    "eStraightThrough"
                },
            ),
        ]);
        x.close("CABLE");
        x.close("LINK");
    }
    x.close("LINKS");
    x.empty("SHAPETESTS");
    x.empty("DESCRIPTION");
    x.close("NETWORK");
    x.open("SCENARIOSET");
    x.open("SCENARIO");
    x.attr("NAME", &[("translate", "true")], "Scenario 0");
    x.empty("DESCRIPTION");
    x.close("SCENARIO");
    x.close("SCENARIOSET");
    x.open("OPTIONS");
    x.kv(&[
        ("LANGUAGE", "default.ptl"),
        ("ANIMATION", "true"),
        ("MODELSHOWN", "true"),
        ("LINKLIGHTSSHOWN", "true"),
        ("PORTSHOWN", "false"),
        ("HIDEPHYSICAL", "false"),
        ("HIDECONFIG", "false"),
        ("HIDESERVICES", "false"),
        ("HIDECLI", "false"),
        ("HIDEDESKTOP", "false"),
        ("HIDEGUI", "false"),
        ("SHOW_BOTTOM_TOOLBAR", "true"),
        ("SHOW_RIGHT_TOOLBAR", "true"),
        ("SHOW_MAIN_TOOLBAR", "true"),
        ("ENABLE_EXTERNAL_NETWORK_ACCESS", "false"),
        ("ENABLE_NETCON_REST_API_EXTERNAL_ACCESS", "false"),
        ("IPC_ALLOWREMOTEAPPS", "false"),
        ("IPCLISTENSTARTUP", "false"),
    ]);
    for k in [
        "COLOR",
        "FONT",
        "IPC_MANAGER",
        "SCRIPT_MODULE_MANAGER",
        "USER_APP_MANAGER",
    ] {
        x.empty(k);
    }
    x.close("OPTIONS");
    x.open("PHYSICALWORKSPACE");
    x.tag("HOMERACK", phys_path(&[1, 2, 3, 4, 5]));
    let ps = [
        Phys {
            id: 1,
            typ: 0,
            name: "Intercity".into(),
            x: 0,
            y: 0,
            w: "20000".into(),
            h: "12400".into(),
            d: "30".into(),
            scale: "5.8".into(),
        },
        Phys {
            id: 2,
            typ: 1,
            name: "Home City".into(),
            x: 200,
            y: 200,
            w: "2000".into(),
            h: "1240".into(),
            d: "30".into(),
            scale: "0.58".into(),
        },
        Phys {
            id: 3,
            typ: 2,
            name: "NetLab Network".into(),
            x: 100,
            y: 100,
            w: "200".into(),
            h: "124".into(),
            d: "4".into(),
            scale: "0.058".into(),
        },
        Phys {
            id: 4,
            typ: 3,
            name: "Wiring Closet".into(),
            x: 800,
            y: 300,
            w: "20".into(),
            h: "20".into(),
            d: "4".into(),
            scale: "0.2".into(),
        },
    ];
    physical(&mut x, &ps[0], |x| {
        physical(x, &ps[1], |x| {
            physical(x, &ps[2], |x| {
                let device_phys = |i: usize, n: &Node, router: bool| Phys {
                    id: 101 + i as u64,
                    typ: 6,
                    name: n.name.clone(),
                    x: if router { 4 } else { n.position.x / 2 },
                    y: if router { 0 } else { n.position.y / 2 },
                    w: "0".into(),
                    h: "0".into(),
                    d: "0".into(),
                    scale: "1".into(),
                };
                physical(x, &ps[3], |x| {
                    let rack = |id, index: usize| Phys {
                        id,
                        typ: 4,
                        name: format!("NetLab Rack {}", index + 1),
                        x: (index % 5) as i32 * 120,
                        y: (index / 5) as i32 * 160,
                        w: "0".into(),
                        h: "0".into(),
                        d: "0".into(),
                        scale: "1".into(),
                    };
                    if router_racks.is_empty() {
                        physical(x, &rack(5, 0), |_| {});
                    } else {
                        for (i, n) in plan.nodes.iter().enumerate() {
                            if let Some(&id) = router_racks.get(&n.id) {
                                let index = if id == 5 { 0 } else { (id - 10000) as usize };
                                physical(x, &rack(id, index), |x| {
                                    physical(x, &device_phys(i, n, true), |_| {})
                                });
                            }
                        }
                    }
                });
                for (i, n) in plan.nodes.iter().enumerate() {
                    if mappings[&n.id].role != "Router" {
                        physical(x, &device_phys(i, n, false), |_| {});
                    }
                }
            })
        })
    });
    x.kv(&[
        ("BGPATH_TILED", "false"),
        ("GRID_COLOR", "#dcdcdc"),
        ("NOTES", ""),
    ]);
    for (k, a, b) in [
        ("INTERCITY_GRID", 2000, 1240),
        ("CITY_GRID", 200, 124),
        ("BUILDING_GRID", 20, 12),
        ("GENERIC_CONTAINER_GRID", 1, 1),
    ] {
        x.open(k);
        x.tag("X", a);
        x.tag("Y", b);
        x.tag("ENABLED", "false");
        x.close(k);
    }
    x.close("PHYSICALWORKSPACE");
    x.empty("FILTERS");
    x.open("CLUSTERS");
    x.open("ROOTCLUSTER");
    x.kv(&[
        ("NAME", "Root"),
        ("CLUSTERID", "1-1"),
        ("TILED_BG", "false"),
    ]);
    x.close("ROOTCLUSTER");
    x.close("CLUSTERS");
    for k in [
        "LINES",
        "RECTANGLES",
        "ELLIPSES",
        "POLYGONS",
        "USER_PROFILE",
        "MULTIUSER",
        "GEOVIEW_GRAPHICSITEMS",
        "SCRIPT_MODULE",
        "CODE_TESTING",
        "COMMAND_LOGS",
        "CEPS",
        "EXT_PORT_MGR",
    ] {
        x.empty(k);
    }
    x.close("PACKETTRACER5");
    Ok(x.0)
}
fn encode(xml: &[u8]) -> Result<Vec<u8>, String> {
    let len = u32::try_from(xml.len()).map_err(|_| "XML too large")?;
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(xml).map_err(|e| e.to_string())?;
    let compressed = z.finish().map_err(|e| e.to_string())?;
    let mut p = len.to_be_bytes().to_vec();
    p.extend_from_slice(&compressed);
    let n = p.len();
    for (i, b) in p.iter_mut().enumerate() {
        *b ^= (n - i) as u8;
    }
    // These are public format constants for the unauthenticated-user document container,
    // not user credentials. Never use the format's fixed values to protect secrets.
    // EAX uses CMAC domain separation and a big-endian CTR stream. Twofish accepts
    // a 128-bit key via new_from_slice; its generic KeySize is 256 bits.
    let cipher = Twofish::new_from_slice(&[0x89; 16]).map_err(|_| "cipher setup")?;
    let omac = |domain: u8, data: &[u8]| {
        let mut mac = Cmac::<Twofish>::inner_init(cipher.clone());
        let mut prefix = [0u8; 16];
        prefix[15] = domain;
        mac.update(&prefix);
        mac.update(data);
        mac.finalize().into_bytes()
    };
    let nonce = omac(0, &[0x10; 16]);
    let header = omac(1, &[]);
    let mut c = p;
    let core =
        ctr::CtrCore::<Twofish, ctr::flavors::Ctr128BE>::inner_iv_init(cipher.clone(), &nonce);
    ctr::Ctr128BE::<Twofish>::from_core(core).apply_keystream(&mut c);
    let mac = omac(2, &c);
    c.extend((0..16).map(|i| nonce[i] ^ header[i] ^ mac[i]));
    let n = c.len();
    let mut out = vec![0; n];
    for (i, b) in c.iter().enumerate() {
        out[n - 1 - i] = b ^ ((n.wrapping_sub(i.wrapping_mul(n))) as u8);
    }
    Ok(out)
}
/// Generates a real standalone PKT container (experimental subset, exact reader 8.2.2).
pub fn preview(project: &Project) -> Result<Preview, String> {
    let plan: Plan =
        serde_json::from_value(packet_tracer::export_plan(project)?).map_err(|e| e.to_string())?;
    if plan.nodes.len() > 1000 || plan.links.len() > 4000 {
        return Err("standalone PKT topology limit exceeded".into());
    }
    let mut warnings = plan.warnings.clone();
    if plan
        .nodes
        .iter()
        .any(|n| n.kind == "phone" || n.config.get("voip").is_some())
    {
        warnings.push("CME: 2811/7960 tested in Packet Tracer 8.2.2; wait for DHCP, STP and ARP convergence before dialing. Other combinations are not yet verified.".into());
    }
    if plan
        .nodes
        .iter()
        .any(|n| n.config.get("router_dhcp").is_some() || n.config.get("dhcp_relay").is_some())
    {
        warnings.push("Router DHCP / relay: configuration is exported, native behavior still needs validation.".into());
    }
    let mut mappings = BTreeMap::new();
    for n in &plan.nodes {
        if n.name.is_empty() || n.name.chars().any(|c| c.is_control()) {
            return Err(err(n, "invalid device name"));
        }
        let config = &n.config;
        let allowed = match n.kind.as_str() {
            "router" => &[
                "disabled_ports",
                "interface_ipv4",
                "static_routes",
                "device_hostname",
                "router_dhcp",
                "dhcp_pools",
                "dhcp_relay",
                "voip",
            ][..],
            "switch" => &["disabled_ports", "switch_vlan", "device_hostname"][..],
            "pc" => &[
                "disabled_ports",
                "host_ipv4",
                "host_gateway",
                "host_dns",
                "dhcp_client",
            ][..],
            "server" => &[
                "disabled_ports",
                "host_ipv4",
                "host_gateway",
                "host_dns",
                "dhcp_client",
                "dhcp_pools",
                "dns",
            ][..],
            "phone" => &["disabled_ports", "dhcp_client"][..],
            "hub" | "bridge" | "repeater" => &["disabled_ports"][..],
            _ => return Err(err(n, "unsupported native device role")),
        };
        fields_only(config, allowed).map_err(|e| err(n, &e))?;
        let m = map(n, &mut warnings)?;
        mappings.insert(n.id, m);
    }
    let xml = write_xml(&plan, &mappings)?;
    if xml.chars().any(|c| {
        c == '\u{fffe}' || c == '\u{ffff}' || c.is_control() && !matches!(c, '\t' | '\n' | '\r')
    }) {
        return Err("invalid XML character".into());
    }
    Ok(Preview {
        warnings,
        bytes: encode(xml.as_bytes())?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_dns_a_records_preserve_status_name_address_and_ttl() {
        let p = crate::open(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals/PR8.5-IP-Telephony-2811.cnl"),
        )
        .unwrap()
        .project;
        let mut plan: Plan =
            serde_json::from_value(packet_tracer::export_plan(&p).unwrap()).unwrap();
        let server = plan.nodes.iter_mut().find(|n| n.kind == "server").unwrap();
        server.config["dns"] = serde_json::json!({"enabled":true,"zone":[["server.lab",{"address":"8.8.8.8","ttl":60}]]});
        let mut x = Xml(String::new());
        dns_server(&mut x, server).unwrap();
        assert_eq!(
            x.0,
            "<DNS_SERVER><ENABLED>1</ENABLED><NAMESERVER-DATABASE><RESOURCE-RECORD><TYPE>A-REC</TYPE><NAME>server.lab</NAME><TTL>60</TTL><IPADDRESS>8.8.8.8</IPADDRESS></RESOURCE-RECORD></NAMESERVER-DATABASE></DNS_SERVER>"
        );
        server.config["dns"]["zone"] =
            serde_json::json!([["server.lab",{"address":"2001:db8::1","ttl":60}]]);
        assert!(dns_server(&mut Xml(String::new()), server).is_err());
    }
    #[test]
    fn router_dhcp_named_and_bounded_legacy_have_exact_ios_pool_configuration() {
        let p = crate::open(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals/PR8.5-IP-Telephony-2811.cnl"),
        )
        .unwrap()
        .project;
        let mut plan: Plan =
            serde_json::from_value(packet_tracer::export_plan(&p).unwrap()).unwrap();
        let n = plan.nodes.iter_mut().find(|n| n.kind == "router").unwrap();
        let m = map(n, &mut Vec::new()).unwrap();
        n.config = serde_json::json!({
            "interface_ipv4": {"0":{"address":"172.0.0.1","prefix":16}},
            "router_dhcp":{"pools":[["lab",{"network":"192.168.0.0","prefix":24,"gateway":"192.168.0.1","dns":"8.8.8.8","tftp_server":"192.168.0.1"}]],"exclusions":[["192.168.0.2","192.168.0.4"]]}
        });
        let lines = ios_config(n, &m).unwrap().join("\n");
        assert!(lines.contains("ip dhcp pool lab\n network 192.168.0.0 255.255.255.0\n default-router 192.168.0.1\n dns-server 8.8.8.8\n option 150 ip 192.168.0.1"));
        assert!(lines.contains("ip dhcp excluded-address 192.168.0.2 192.168.0.4"));
        n.config = serde_json::json!({
            "interface_ipv4":{"0":{"address":"172.0.0.1","prefix":16}},
            "dhcp_pools":{"0":{"start":"172.0.0.10","slots":64,"prefix":16,"gateway":"172.0.0.1","dns":null,"exclusions":[],"tftp_server":"172.0.0.1"}}
        });
        let lines = ios_config(n, &m).unwrap().join("\n");
        assert!(lines.contains("ip dhcp pool netlab-port-0\n network 172.0.0.0 255.255.0.0\n default-router 172.0.0.1\n option 150 ip 172.0.0.1"));
        assert!(lines.contains("ip dhcp excluded-address 172.0.0.1 172.0.0.9"));
        assert!(lines.contains("ip dhcp excluded-address 172.0.0.74 172.0.255.254"));
    }
    #[test]
    fn standalone_candidate_files() {
        for name in ["PR8-VLAN10-20.cnl", "PR8.5-IP-Telephony-2811.cnl"] {
            let file = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals")
                .join(name);
            let p = crate::open(&file).unwrap().project;
            let out = preview(&p).unwrap();
            assert!(out.size() > 1000);
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join("out.pkt");
            out.save(&path).unwrap();
            assert!(out.save(&path).is_err());
        }
    }
    #[test]
    fn phone_pc_link_roundtrip_and_both_export_paths_preserve_ports() {
        use netlab_topology::{Command, Endpoint};
        let mut p = crate::open(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals/PR8.5-IP-Telephony-2811.cnl"),
        )
        .unwrap()
        .project;
        let phone = p.nodes().find(|(_, n)| n.name == "IP Phone0").unwrap().0;
        let pc = p.nodes().find(|(_, n)| n.name == "PC0").unwrap().0;
        let pc_port = Endpoint { node: pc, port: 0 };
        let link = p.link_at(pc_port).unwrap().0;
        p.apply(Command::Disconnect(link)).unwrap();
        p.apply(Command::Connect {
            a: Endpoint {
                node: phone,
                port: 1,
            },
            b: pc_port,
            cable: None,
        })
        .unwrap();
        let bytes = crate::write_to(std::io::Cursor::new(Vec::new()), &p)
            .unwrap()
            .into_inner();
        let reopened = crate::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        assert_eq!(p, reopened);
        let plan: Plan =
            serde_json::from_value(packet_tracer::export_plan(&reopened).unwrap()).unwrap();
        let handset = plan.nodes.iter().find(|n| n.id == phone.get()).unwrap();
        let m = map(handset, &mut Vec::new()).unwrap();
        assert_eq!(m.ports[m.chosen[&0]].name, "Switch");
        assert_eq!(m.ports[m.chosen[&1]].name, "PC");
        assert!(m.ports[m.chosen[&1]].mdi_switch);
        let mappings = plan
            .nodes
            .iter()
            .map(|n| (n.id, map(n, &mut Vec::new()).unwrap()))
            .collect();
        let xml = write_xml(&plan, &mappings).unwrap();
        assert!(xml.contains(">PC</"));
        assert!(preview(&p).is_ok());
        let bridge = packet_tracer::script_preview(&p).unwrap();
        assert!(bridge.expression.contains(r#""name":"PC""#));
    }
    #[test]
    fn cme_tcp_defaults_and_distinct_router_racks() {
        let p = crate::open(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../practicals/PR8.5-IP-Telephony-2811.cnl"),
        )
        .unwrap()
        .project;
        let plan: Plan = serde_json::from_value(packet_tracer::export_plan(&p).unwrap()).unwrap();
        let mappings = plan
            .nodes
            .iter()
            .map(|n| (n.id, map(n, &mut Vec::new()).unwrap()))
            .collect();
        let xml = write_xml(&plan, &mappings).unwrap();
        assert_eq!(
            xml.matches("<TCP_MAX_CONNECTING_SESSIONS>100</TCP_MAX_CONNECTING_SESSIONS>")
                .count(),
            2
        );
        assert_eq!(
            xml.matches("<TCP_MAX_OPENED_SESSIONS>1000</TCP_MAX_OPENED_SESSIONS>")
                .count(),
            2
        );
        for rack in [5, 10001] {
            assert!(xml.contains(&format!("<CONTAINER_ID>{}</CONTAINER_ID>", uid(rack))));
            assert!(xml.contains(&format!("<UUID_STR>{}</UUID_STR>", uid(rack))));
        }
        assert_eq!(xml.matches("<TYPE>4</TYPE>").count(), 2);
    }
    #[test]
    fn rejects_unsupported_gateway() {
        let p = crate::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../practicals/WAN-OptIn.cnl"),
        )
        .unwrap()
        .project;
        assert!(preview(&p).is_err());
    }
}
