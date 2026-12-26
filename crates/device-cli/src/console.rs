//! Local console command bridge. The editor sends canonical command strings
//! through the exact Session parser used by the interactive device CLI.
//! Drafts are transactional and contain only results produced by the parser.
use crate::{Error, Mode, Session, settings::Setting};
use netlab_topology::{self as topo, NodeId, Profile, Project};
use std::collections::{BTreeMap, VecDeque};

const HISTORY: usize = 96;

#[derive(Clone, Debug)]
pub struct Event {
    pub prompt: String,
    pub display: String,
    pub remember: Option<String>,
    pub result: Result<String, Error>,
}
#[derive(Clone)]
struct Local {
    session: Session,
    events: VecDeque<Event>,
}
#[derive(Clone, Default)]
pub struct Book(BTreeMap<NodeId, Local>);

impl Book {
    fn local(&mut self, project: &Project, node: NodeId) -> &mut Local {
        self.0.entry(node).or_insert_with(|| Local {
            session: Session::console(project, node),
            events: VecDeque::new(),
        })
    }
    pub fn session(&mut self, project: &Project, node: NodeId) -> Session {
        self.local(project, node).session.clone()
    }
    pub fn update_session(&mut self, project: &Project, node: NodeId, session: Session) {
        self.local(project, node).session = session;
    }
    pub fn drain(&mut self, node: NodeId) -> Vec<Event> {
        self.0
            .get_mut(&node)
            .map(|local| local.events.drain(..).collect())
            .unwrap_or_default()
    }
    pub fn invalidate(&mut self, node: NodeId) {
        self.0.remove(&node);
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn target<'a>(&'a mut self, project: &'a mut Project) -> Target<'a> {
        Target {
            book: self,
            project,
        }
    }
    pub fn draft(&self, project: &Project) -> Draft {
        Draft {
            book: self.clone(),
            project: project.clone(),
        }
    }
    fn publish(&mut self, node: NodeId, session: Session, events: Vec<Event>) {
        let state = self
            .0
            .get_mut(&node)
            .expect("console created before submission");
        state.session = session;
        for event in events {
            if state.events.len() >= HISTORY {
                state.events.pop_front();
            }
            state.events.push_back(event);
        }
    }
}

pub struct Draft {
    book: Book,
    project: Project,
}
impl Draft {
    pub fn target(&mut self) -> Target<'_> {
        self.book.target(&mut self.project)
    }
    pub fn finish(self) -> (Project, Book) {
        (self.project, self.book)
    }
    /// Detached validation only. A preview never affects the live console.
    pub fn preview(project: &Project) -> Self {
        let local = project
            .nodes()
            .map(|(node, _)| {
                (
                    node,
                    Local {
                        session: Session::remote(15),
                        events: VecDeque::new(),
                    },
                )
            })
            .collect();
        Self {
            book: Book(local),
            project: project.clone(),
        }
    }
}
impl std::ops::Deref for Draft {
    type Target = Project;
    fn deref(&self) -> &Project {
        &self.project
    }
}

pub struct Target<'a> {
    book: &'a mut Book,
    project: &'a mut Project,
}
impl Target<'_> {
    pub fn submit(&mut self, node: NodeId, setting: Setting) -> Result<(), topo::Error> {
        let managed = self
            .project
            .node(node)
            .is_some_and(|n| matches!(n.profile, Profile::Router | Profile::Switch));
        if self.project.powered(node) != Some(true) {
            return Err(topo::Error::UnknownNode);
        }
        let original = self.book.session(self.project, node);
        if original.authentication_pending() {
            return Err(topo::Error::InvalidSnapshot);
        }
        let original_mode = original.mode();
        // Do not discard an interactive DHCP/ACL/interface draft to run GUI edits.
        if managed && !matches!(original_mode, Mode::User | Mode::Privileged | Mode::Global) {
            let mut session = original;
            let mut trial = self.project.clone();
            let text = setting
                .text_command()
                .map_err(|_| topo::Error::InvalidSnapshot)?;
            let mut events = Vec::new();
            let _ = run(&mut session, &mut trial, node, &text, &mut events);
            self.book.publish(node, session, events);
            return Err(topo::Error::InvalidSnapshot);
        }
        let mut start = original;
        let mut base = self.project.clone();
        let mut initial = Vec::new();
        if managed
            && start.mode() == Mode::User
            && (run(&mut start, &mut base, node, "enable", &mut initial).is_err()
                || start.authentication_pending())
        {
            self.book.publish(node, start, initial);
            return Err(topo::Error::InvalidSnapshot);
        }
        let text = setting
            .text_command()
            .map_err(|_| topo::Error::InvalidSnapshot)?;
        let mut expected = base.clone();
        let mut extension_session = start.clone();
        let mut extension_events = initial.clone();
        let extension_result = run(
            &mut extension_session,
            &mut expected,
            node,
            &text,
            &mut extension_events,
        );
        if extension_result.is_err() {
            // The real parser rejected the command; retain the normal terminal
            // error, but do not commit a partially changed configuration.
            self.book.publish(node, extension_session, extension_events);
            return Err(topo::Error::InvalidSnapshot);
        }
        let mut selected = (expected, extension_session, extension_events);
        if managed && let Some(native) = native_commands(&setting, &base, &selected.0, node) {
            let mut session = start;
            let mut events = initial;
            let result = (|| {
                if native.global && session.mode() != Mode::Global {
                    run(
                        &mut session,
                        &mut base,
                        node,
                        "configure terminal",
                        &mut events,
                    )?;
                } else if !native.global && session.mode() == Mode::Global {
                    run(&mut session, &mut base, node, "end", &mut events)?;
                }
                for command in native.lines {
                    run(&mut session, &mut base, node, &command, &mut events)?;
                }
                Ok::<_, Error>(())
            })();
            // The native sequence is accepted only when the parser produced
            // precisely the same model as the canonical typed command. Any
            // unsupported syntax or side effect selects the genuine extension.
            if result.is_ok() && base == selected.0 {
                selected = (base, session, events);
            }
        }
        let (mut candidate, mut session, mut events) = selected;
        if managed && !matches!(setting, Setting::Restore) {
            let restore = (|| {
                if original_mode == Mode::Global && session.mode() == Mode::Privileged {
                    run(
                        &mut session,
                        &mut candidate,
                        node,
                        "configure terminal",
                        &mut events,
                    )?;
                } else if original_mode != Mode::Global && session.mode() == Mode::Global {
                    run(&mut session, &mut candidate, node, "end", &mut events)?;
                }
                if original_mode == Mode::User && session.mode() == Mode::Privileged {
                    // If the operator has just entered an enable password, their
                    // original session is Privileged, so this is not triggered.
                    run(&mut session, &mut candidate, node, "disable", &mut events)?;
                }
                Ok::<_, Error>(())
            })();
            if restore.is_err() {
                return Err(topo::Error::InvalidSnapshot);
            }
        }
        *self.project = candidate;
        self.book.publish(node, session, events);
        Ok(())
    }
}

fn run(
    session: &mut Session,
    project: &mut Project,
    node: NodeId,
    line: &str,
    events: &mut Vec<Event>,
) -> Result<(), Error> {
    let prompt = session.prompt(project, node).unwrap_or_default();
    let display = if session.secret_input() {
        "[redacted]".into()
    } else {
        crate::redact_command(line)
    };
    let remember = (!session.authentication_pending() && display == line).then(|| line.to_owned());
    let result = session
        .execute(project, node, line)
        .map(|reply| reply.output);
    let status = result.as_ref().map(|_| ()).map_err(|error| *error);
    events.push(Event {
        prompt,
        display,
        remember,
        result,
    });
    status
}

struct Native {
    global: bool,
    lines: Vec<String>,
}
fn native_commands(
    setting: &Setting,
    project: &Project,
    expected: &Project,
    node: NodeId,
) -> Option<Native> {
    use Setting::*;
    use std::fmt::Write as _;
    let ports = project.node(node)?.ports();
    let mut body = String::new();
    let interface = |port| crate::device_interface_name(project, node, port);
    let mut global = true;
    match setting {
        Save => {
            global = false;
            body.push_str("write memory\n");
        }
        Restore => {
            global = false;
            body.push_str("reload\n");
        }
        Hostname(Some(name)) => {
            let _ = writeln!(body, "hostname {name}");
        }
        Port(port, enabled) => {
            let _ = writeln!(
                body,
                "interface {}\n{}\nexit",
                interface(*port)?,
                if *enabled { "no shutdown" } else { "shutdown" }
            );
        }
        InterfaceIpv4(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(ip) = value {
                let _ = writeln!(
                    body,
                    "ip address {} {}",
                    ip.address(),
                    crate::dotted_mask(ip.prefix())
                );
            } else {
                body.push_str("no ip address\n");
            }
            body.push_str("exit\n");
        }
        InterfaceIpv6(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            body.push_str("no ipv6 address\n");
            if let Some(value) = value {
                for addr in value.addresses() {
                    let _ = writeln!(
                        body,
                        "ipv6 address {}/{}",
                        addr.address(),
                        addr.network().prefix()
                    );
                }
            }
            body.push_str("exit\n");
        }
        Copper(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            let current = project.copper_settings(topo::Endpoint { node, port: *port }, false)?;
            if current.speed_mbps != value.speed_mbps {
                if value.speed_mbps == 0 {
                    body.push_str("no speed\n");
                } else {
                    let _ = writeln!(body, "speed {}", value.speed_mbps);
                }
            }
            if current.duplex != value.duplex {
                let duplex = match value.duplex {
                    topo::Duplex::Auto => "auto",
                    topo::Duplex::Half => "half",
                    topo::Duplex::Full => "full",
                };
                let _ = writeln!(body, "duplex {duplex}");
            }
            if current.mtu != value.mtu {
                let _ = writeln!(body, "mtu {}", value.mtu);
            }
            if current.fixed_mdi != value.fixed_mdi {
                body.push_str(if value.fixed_mdi {
                    "no mdix auto\n"
                } else {
                    "mdix auto\n"
                });
            }
            body.push_str("exit\n");
        }
        Clock(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(value) = value {
                let _ = writeln!(body, "clock rate {value}");
            } else {
                body.push_str("no clock rate\n");
            }
            body.push_str("exit\n");
        }
        StaticRoutes(table) => {
            let current = project.static_routes(node, false);
            if let Some(current) = current {
                for r in current.iter() {
                    if !table.iter().any(|entry| entry == r) {
                        let _ = writeln!(
                            body,
                            "no ip route {} {} {}",
                            r.destination.address(),
                            crate::dotted_mask(r.destination.prefix()),
                            r.next_hop
                        );
                    }
                }
            }
            for r in table.iter() {
                if !current.is_some_and(|current| current.iter().any(|entry| entry == r)) {
                    let _ = writeln!(
                        body,
                        "ip route {} {} {}",
                        r.destination.address(),
                        crate::dotted_mask(r.destination.prefix()),
                        r.next_hop
                    );
                }
            }
        }
        Rip(value) => {
            if project.rip_config(node, false).is_some() {
                body.push_str("no router rip\n");
            }
            if let Some(value) = value {
                crate::rip::write_config(&mut body, ports, value);
            }
        }
        RouterDhcp(value) => {
            if let Some(old) = project.router_dhcp(node, false) {
                for (name, _) in old.pools() {
                    let _ = writeln!(body, "no ip dhcp pool {name}");
                }
                for range in old.exclusions() {
                    let (start, end) = (range.start(), range.end());
                    if start == end {
                        let _ = writeln!(body, "no ip dhcp excluded-address {start}");
                    } else {
                        let _ = writeln!(body, "no ip dhcp excluded-address {start} {end}");
                    }
                }
            }
            crate::dhcp::write_config(&mut body, value);
        }
        DhcpRelay(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(value) = value {
                let _ = writeln!(body, "ip helper-address {}", value.server());
            } else if let Some(old) =
                project.dhcp_relay(topo::Endpoint { node, port: *port }, false)
            {
                let _ = writeln!(body, "no ip helper-address {}", old.server());
            }
            body.push_str("exit\n");
        }
        Ripng(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            match value {
                Some(topo::ripng::Mode::Active) => body.push_str("ipv6 ripng active\n"),
                Some(topo::ripng::Mode::Passive) => body.push_str("ipv6 ripng passive\n"),
                None => body.push_str("no ipv6 ripng\n"),
            }
            body.push_str("exit\n");
        }
        Ospf(port, version, value) => {
            let family = if *version == topo::ospf::Version::V2 {
                "ip"
            } else {
                "ipv6"
            };
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(value) = value {
                let mode = match value.mode {
                    topo::ospf::Mode::Active => "active",
                    topo::ospf::Mode::Passive => "passive",
                };
                let _ = writeln!(body, "{family} ospf {mode} {} {}", value.area, value.cost);
            } else {
                let _ = writeln!(body, "no {family} ospf");
            }
            body.push_str("exit\n");
        }
        Eigrp(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(value) = value {
                let mode = match value.mode {
                    topo::eigrp::Mode::Active => "active",
                    topo::eigrp::Mode::Passive => "passive",
                };
                let _ = writeln!(
                    body,
                    "ip eigrp {mode} {} {} {}",
                    value.asn, value.bandwidth_kbps, value.delay_tens_us
                );
            } else {
                body.push_str("no ip eigrp\n");
            }
            body.push_str("exit\n");
        }
        Hsrp(port, value) => {
            let _ = writeln!(body, "interface {}", interface(*port)?);
            if let Some(old) = project.hsrp_interface(topo::Endpoint { node, port: *port }, false) {
                let _ = writeln!(body, "no standby {} ip {}", old.group, old.virtual_ip());
            }
            if let Some(value) = value {
                let _ = writeln!(
                    body,
                    "standby {} ip {}\nstandby {} priority {}",
                    value.group,
                    value.virtual_ip(),
                    value.group,
                    value.priority
                );
                let _ = writeln!(
                    body,
                    "{}standby {} preempt",
                    if value.preempt { "" } else { "no " },
                    value.group
                );
            }
            body.push_str("exit\n");
        }
        SpanningTree(value) => {
            if project.spanning_tree(node, false).is_some() {
                body.push_str("no spanning-tree\n");
            }
            if let Some(value) = value {
                crate::spanning_tree::write_tree(&mut body, value);
                for (port, desc) in ports.iter() {
                    if desc.medium == topo::Medium::Copper
                        && let Some(cost) = value.path_cost(port)
                    {
                        let _ = writeln!(
                            body,
                            "interface {}\nspanning-tree cost {}\nexit",
                            interface(port)?,
                            u32::from(cost)
                        );
                    }
                }
            }
        }
        Discovery(value) => {
            let old = project.discovery(node, false).cloned().unwrap_or_default();
            if old.cdp_enabled != value.cdp_enabled {
                let _ = writeln!(
                    body,
                    "{}cdp run",
                    if value.cdp_enabled { "" } else { "no " }
                );
            }
            if old.lldp_enabled != value.lldp_enabled {
                let _ = writeln!(
                    body,
                    "{}lldp run",
                    if value.lldp_enabled { "" } else { "no " }
                );
            }
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let (a, b) = (old.port(port), value.port(port));
                if a != b {
                    let _ = writeln!(body, "interface {}", interface(port)?);
                    if a.cdp_disabled != b.cdp_disabled {
                        let _ = writeln!(
                            body,
                            "{}cdp enable",
                            if b.cdp_disabled { "no " } else { "" }
                        );
                    }
                    if a.lldp.sends() != b.lldp.sends() {
                        let _ = writeln!(
                            body,
                            "{}lldp transmit",
                            if b.lldp.sends() { "" } else { "no " }
                        );
                    }
                    if a.lldp.receives() != b.lldp.receives() {
                        let _ = writeln!(
                            body,
                            "{}lldp receive",
                            if b.lldp.receives() { "" } else { "no " }
                        );
                    }
                    body.push_str("exit\n");
                }
            }
        }
        Aggregation(value) => {
            let old = project.aggregation(node, false);
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let before = old.and_then(|config| config.member(port));
                let after = value.member(port);
                if before != after && before.is_some() {
                    let _ = writeln!(
                        body,
                        "interface {}\nno channel-group\nexit",
                        interface(port)?
                    );
                }
            }
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let before = old.and_then(|config| config.member(port));
                if let Some(after) = value.member(port)
                    && before != Some(after)
                {
                    let _ = writeln!(body, "interface {}", interface(port)?);
                    crate::aggregation::write_member(&mut body, after);
                    body.push_str("exit\n");
                }
            }
        }
        PortSecurity(value) => {
            let old = project.port_security(node, false);
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let before = old.and_then(|cfg| cfg.port(port));
                let after = value.port(port);
                if before != after {
                    let _ = writeln!(body, "interface {}", interface(port)?);
                    if before.is_some() {
                        body.push_str("no switchport port-security\n");
                    }
                    if let Some(after) = after {
                        crate::port_security::write_port(&mut body, after);
                    }
                    body.push_str("exit\n");
                }
            }
        }
        Voip(value) => {
            if matches!(
                project.voip(node, false),
                Some(topo::voip::Config::Cme { .. })
            ) {
                body.push_str("no telephony-service\n");
            }
            if let Some(topo::voip::Config::Cme { settings }) = value {
                crate::cme::write_config(&mut body, settings);
            } else if value.is_some() {
                return None;
            }
        }
        Ipv6Routes(value) => {
            let route_text = |route: &topo::ipv6::ConfiguredRoute, remove: bool| {
                let mut text = format!(
                    "{}ipv6 route {}/{}",
                    if remove { "no " } else { "" },
                    route.destination.address(),
                    route.destination.prefix()
                );
                if let Some(port) = route.port {
                    let _ = write!(text, " {}", interface(port)?);
                }
                let _ = write!(text, " {}", route.next_hop);
                Some(text)
            };
            let old = project.ipv6_routes(node, false);
            if let Some(old) = old {
                for route in old.routes() {
                    if !value.routes().contains(route) {
                        let _ = writeln!(body, "{}", route_text(route, true)?);
                    }
                }
            }
            for route in value.routes() {
                if !old.is_some_and(|old| old.routes().contains(route)) {
                    let _ = writeln!(body, "{}", route_text(route, false)?);
                }
            }
        }
        Dtp(value) => {
            let old = project.dtp(node, false);
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let before = old.and_then(|cfg| cfg.port(port));
                let after = value.port(port);
                if before != after {
                    let _ = writeln!(body, "interface {}", interface(port)?);
                    if let Some(after) = after {
                        crate::vlan::write_dtp_port(&mut body, after);
                    } else {
                        body.push_str("switchport nonegotiate\n");
                    }
                    body.push_str("exit\n");
                }
            }
        }
        Management(value) => {
            let old = project.management(node, false).cloned().unwrap_or_default();
            body.push_str(&management_diff(&old, value));
        }
        Acl(value) => {
            use topo::acl::{Direction, Kind};
            if let Some(old) = project.acl(node, false) {
                for port in old.ports() {
                    for (direction, label) in [(Direction::In, "in"), (Direction::Out, "out")] {
                        if let Some((name, _)) = old.binding(port, direction) {
                            let _ = writeln!(
                                body,
                                "interface {}\nno ip access-group {name} {label}\nexit",
                                interface(port)?
                            );
                        }
                    }
                }
                for (name, list) in old.lists() {
                    let kind = if list.kind() == Kind::Standard {
                        "standard"
                    } else {
                        "extended"
                    };
                    let _ = writeln!(body, "no ip access-list {kind} {name}");
                }
            }
            crate::acl::write_lists(&mut body, value);
            for port in value.ports() {
                let _ = writeln!(body, "interface {}", interface(port)?);
                crate::acl::write_bindings(&mut body, value, port);
                body.push_str("exit\n");
            }
        }
        Nat(value) => {
            if project.nat(node, false).is_some() {
                return None;
            }
            if value.is_some() {
                for (port, desc) in ports.iter() {
                    if desc.short.is_none() {
                        continue;
                    }
                    let at = topo::Endpoint { node, port };
                    if expected
                        .nat(node, false)
                        .and_then(|cfg| cfg.side(port))
                        .is_some()
                    {
                        let _ = writeln!(body, "interface {}", interface(port)?);
                        crate::nat_cli::write_port(&mut body, expected, at, false);
                        body.push_str("exit\n");
                    }
                }
                crate::nat_cli::write_rules(&mut body, expected, node, false);
            }
        }
        Vtp(value) => {
            if let Some(value) = value {
                crate::vtp::write_config(&mut body, value);
            } else {
                body.push_str("no vtp domain\n");
            }
        }
        SwitchVlan(value) => {
            let old = project
                .switch_vlan(node, false)
                .cloned()
                .unwrap_or_default();
            for (id, name) in value.registry().entries() {
                if old
                    .registry()
                    .entries()
                    .find(|(old_id, _)| *old_id == id)
                    .is_none_or(|(_, old_name)| old_name != name)
                {
                    let _ = writeln!(body, "vlan {}\nname {name}\nexit", u16::from(id));
                }
            }
            for (port, desc) in ports.iter() {
                if desc.medium != topo::Medium::Copper {
                    continue;
                }
                let before = old.port(port);
                let after = value.port(port);
                let before_voice = old.voice_vlan(port);
                let after_voice = value.voice_vlan(port);
                if before != after || before_voice != after_voice {
                    let _ = writeln!(body, "interface {}", interface(port)?);
                    if before != after {
                        match after {
                            topo::vlan::Port::Access { id } => {
                                let _ = writeln!(
                                    body,
                                    "switchport mode access\nswitchport access vlan {}",
                                    u16::from(id)
                                );
                            }
                            p => crate::vlan::write_vlan_port(&mut body, p),
                        }
                    }
                    if before_voice != after_voice {
                        if let Some(id) = after_voice {
                            let _ = writeln!(body, "switchport voice vlan {}", u16::from(id));
                        } else {
                            body.push_str("no switchport voice vlan\n");
                        }
                    }
                    body.push_str("exit\n");
                }
            }
            for (id, _) in old.registry().entries() {
                if !value.registry().contains(id) {
                    let _ = writeln!(body, "no vlan {}", u16::from(id));
                }
            }
        }
        Svi(value) => {
            if let Some(old) = project.switch_interfaces(node, false) {
                for entry in old.interfaces() {
                    if value.get(entry.vlan).is_none() {
                        let _ = writeln!(body, "no interface vlan {}", u16::from(entry.vlan));
                    }
                }
            }
            crate::svi::write_config(&mut body, value);
        }
        Subinterfaces(value) => {
            if let Some(old) = project.subinterfaces(node, false) {
                for entry in old.interfaces() {
                    if value.get(entry.id).is_none() {
                        let _ = writeln!(
                            body,
                            "no interface {}.{}",
                            interface(entry.id.parent)?,
                            u16::from(entry.id.vlan)
                        );
                    }
                }
            }
            crate::subinterface::write_config(&mut body, ports, value);
        }
        _ => return None,
    }
    let lines = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_owned())
        .collect();
    Some(Native { global, lines })
}

/// Native IOS-like commands for changes from the management form. The caller
/// still runs the entire sequence through Session and checks exact equivalence
/// with the canonical setting before selecting it.
fn management_diff(old: &topo::management::Config, new: &topo::management::Config) -> String {
    use std::fmt::Write as _;
    use topo::management::{Line, Login, Secret, Transport, VtyPolicy};
    fn credential(out: &mut String, keyword: &str, old: &Option<Secret>, new: &Option<Secret>) {
        if old != new {
            if let Some(secret) = new {
                let _ = writeln!(out, "{keyword} nlhash {}", secret.digest());
            } else {
                let _ = writeln!(out, "no {keyword}");
            }
        }
    }
    fn line_delta(out: &mut String, before: &Line, after: &Line) {
        credential(out, "password", &before.password, &after.password);
        if before.login != after.login {
            let _ = writeln!(
                out,
                "{}",
                match after.login {
                    Login::None => "no login",
                    Login::Password => "login",
                    Login::Local => "login local",
                }
            );
        }
    }
    fn vty_delta(before: &VtyPolicy, after: &VtyPolicy) -> String {
        let mut commands = String::new();
        line_delta(&mut commands, &before.line, &after.line);
        if before.transport != after.transport {
            let _ = writeln!(
                commands,
                "transport input {}",
                match after.transport {
                    Transport::None => "none",
                    Transport::Telnet => "telnet",
                    Transport::Ssh => "ssh",
                    Transport::Both => "ssh telnet",
                }
            );
        }
        if before.access_class != after.access_class {
            if let Some(id) = &after.access_class {
                let _ = writeln!(commands, "access-class {id} in");
            } else if let Some(id) = &before.access_class {
                let _ = writeln!(commands, "no access-class {id} in");
            }
        }
        commands
    }
    fn section(out: &mut String, label: &str, section: &str) {
        if !section.is_empty() {
            let _ = writeln!(out, "{label}\n{section}exit");
        }
    }
    let mut out = String::new();
    credential(
        &mut out,
        "enable password",
        &old.enable_password,
        &new.enable_password,
    );
    credential(
        &mut out,
        "enable secret",
        &old.enable_secret,
        &new.enable_secret,
    );
    for name in old.users.keys() {
        if !new.users.contains_key(name) {
            let _ = writeln!(out, "no username {name}");
        }
    }
    for (name, user) in &new.users {
        if old.users.get(name) != Some(user) {
            let _ = writeln!(
                out,
                "username {name} privilege {} secret nlhash {}",
                user.privilege,
                user.password.digest()
            );
        }
    }
    if old.domain != new.domain {
        if let Some(domain) = &new.domain {
            let _ = writeln!(out, "ip domain-name {domain}");
        } else {
            out.push_str("no ip domain-name\n");
        }
    }
    if old.ssh_keys != new.ssh_keys {
        if new.ssh_keys {
            out.push_str("crypto key generate rsa modulus 1024\n");
        } else {
            out.push_str("crypto key zeroize rsa\n");
        }
    }
    if old.gateway != new.gateway {
        if let Some(gateway) = new.gateway {
            let _ = writeln!(out, "ip default-gateway {gateway}");
        } else {
            out.push_str("no ip default-gateway\n");
        }
    }
    for (label, before, after) in [
        ("line console 0", &old.console, &new.console),
        ("line aux 0", &old.aux, &new.aux),
    ] {
        let mut commands = String::new();
        line_delta(&mut commands, before, after);
        section(&mut out, label, &commands);
    }
    let mut first = 0;
    while first <= 15 {
        let delta = vty_delta(
            &old.vty_policy(first).expect("valid VTY"),
            &new.vty_policy(first).expect("valid VTY"),
        );
        let mut last = first;
        while last < 15
            && vty_delta(
                &old.vty_policy(last + 1).expect("valid VTY"),
                &new.vty_policy(last + 1).expect("valid VTY"),
            ) == delta
        {
            last += 1;
        }
        section(&mut out, &format!("line vty {first} {last}"), &delta);
        first = last + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::SettingEditor as _;
    fn add(project: &mut Project, profile: Profile) -> NodeId {
        let topo::Applied::NodeAdded(node) = project
            .apply(topo::Command::Add {
                profile,
                name: "LAB".into(),
                position: topo::Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        node
    }
    fn replay(before: &Project, node: NodeId, events: &[Event]) -> Project {
        let mut project = before.clone();
        let mut session = Session::console(&project, node);
        for event in events {
            let command = event
                .remember
                .as_ref()
                .expect("public command must have ordinary history");
            assert_eq!(
                session.prompt(&project, node).as_deref(),
                Some(event.prompt.as_str())
            );
            assert_eq!(
                session
                    .execute(&mut project, node, command)
                    .map(|r| r.output),
                event.result
            );
            assert_eq!(event.display, *command);
        }
        project
    }
    #[test]
    fn router_ip_dhcp_and_route_submit_ios_text_and_replay_identically() {
        let mut project = Project::default();
        let node = add(&mut project, Profile::Router);
        let before = project.clone();
        let mut book = Book::default();
        let end = topo::Endpoint { node, port: 0 };
        book.target(&mut project)
            .cli_set_running_interface_ipv4(
                end,
                Some(topo::HostIpv4::new("10.0.0.1".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        book.target(&mut project)
            .cli_set_running_port(end, true)
            .unwrap();
        let mut pool = topo::RouterDhcp::default();
        pool.set_pool(
            "LAN",
            topo::RouterSubnet {
                network: "10.0.0.0".parse().unwrap(),
                prefix: 24,
                gateway: Some("10.0.0.1".parse().unwrap()),
                dns: None,
                tftp_server: None,
            },
        )
        .unwrap();
        book.target(&mut project)
            .cli_set_running_router_dhcp(node, pool)
            .unwrap();
        let mut routes = topo::routing::Table::default();
        routes
            .put(topo::routing::Static {
                destination: topo::routing::Network::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
                next_hop: "10.0.0.2".parse().unwrap(),
            })
            .unwrap();
        book.target(&mut project)
            .cli_set_running_static_routes(node, routes)
            .unwrap();
        let events = book.drain(node);
        for expected in [
            "ip address 10.0.0.1 255.255.255.0",
            "no shutdown",
            "ip dhcp pool lan",
            "ip route 192.0.2.0 255.255.255.0 10.0.0.2",
        ] {
            assert!(
                events.iter().any(|e| e.display == expected),
                "missing native command: {expected}"
            );
        }
        assert_eq!(book.session(&project, node).mode(), Mode::User);
        assert_eq!(replay(&before, node, &events), project);
    }
    #[test]
    fn service_and_wifi_use_real_netlab_command_and_hide_only_private_material() {
        let mut project = Project::default();
        let pc = add(&mut project, Profile::Computer);
        let server = add(&mut project, Profile::Server);
        let before = project.clone();
        let mut book = Book::default();
        book.target(&mut project)
            .cli_set_running_host_ipv4(
                pc,
                Some(topo::HostIpv4::new("10.0.0.2".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        let events = book.drain(pc);
        assert!(
            events
                .iter()
                .any(|event| event.display.contains("10.0.0.2"))
        );
        assert_eq!(replay(&before, pc, &events), project);
        let wifi = topo::wireless::Config {
            role: topo::wireless::Role::Client,
            network: topo::wireless::NetworkName::new("Lab").unwrap(),
            lesson: topo::wireless::Lesson::Wpa2,
            passphrase: topo::wireless::Passphrase::new("lesson-secret"),
            ipv4: None,
        };
        let wifi_text = Setting::Wireless(Some(wifi.clone()))
            .text_command()
            .unwrap();
        let mut expected = project.clone();
        Session::console(&expected, pc)
            .execute(&mut expected, pc, &wifi_text)
            .unwrap();
        book.target(&mut project)
            .cli_set_running_wireless(pc, Some(wifi))
            .unwrap();
        assert_eq!(project, expected);
        let log = book.drain(pc);
        assert_eq!(log[0].display, "netlab set wireless [redacted]");
        assert!(log[0].remember.is_none());
        let conf = topo::ftp::Config {
            enabled: true,
            allow_reader: true,
            ..Default::default()
        };
        let mut expected = project.clone();
        let text = Setting::Ftp(Some(conf.clone())).text_command().unwrap();
        Session::console(&expected, server)
            .execute(&mut expected, server, &text)
            .unwrap();
        book.target(&mut project)
            .cli_set_running_ftp_config(server, Some(conf))
            .unwrap();
        assert_eq!(project, expected);
        assert_eq!(book.drain(server)[0].display, "netlab set ftp [redacted]");
    }
    #[test]
    fn protected_console_and_invalid_edit_never_bypass_parser_or_change_model() {
        let mut project = Project::default();
        let node = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for cmd in [
            "enable",
            "configure terminal",
            "enable secret lab-only",
            "end",
            "disable",
        ] {
            cli.execute(&mut project, node, cmd).unwrap();
        }
        let before = project.clone();
        let mut book = Book::default();
        assert!(
            book.target(&mut project)
                .cli_set_running_hostname(node, Some("Edge".into()))
                .is_err()
        );
        assert_eq!(project, before);
        let events = book.drain(node);
        assert_eq!(events[0].display, "enable");
        let mut local = book.session(&project, node);
        assert!(local.secret_input());
        local.execute(&mut project, node, "lab-only").unwrap();
        book.update_session(&project, node, local);
        book.target(&mut project)
            .cli_set_running_hostname(node, Some("Edge".into()))
            .unwrap();
        assert_eq!(book.session(&project, node).mode(), Mode::Privileged);
        let unchanged = project.clone();
        assert!(
            book.target(&mut project)
                .cli_set_running_interface_ipv4(topo::Endpoint { node, port: 999 }, None)
                .is_err()
        );
        assert_eq!(project, unchanged);
        let logs = book.drain(node);
        assert!(logs.iter().any(|e| e.display == "hostname Edge"));
        assert!(logs.iter().any(|e| e.result.is_err()));
    }
    #[test]
    fn text_configuration_import_is_auth_gated_parser_command() {
        let mut project = Project::default();
        let node = add(&mut project, Profile::Router);
        let mut book = Book::default();
        let before = project.clone();
        let config="hostname IMPORTED\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n no shutdown\n exit".to_owned();
        let setting = Setting::Import(config.clone());
        let text = setting.text_command().unwrap();
        let mut manual = before.clone();
        let mut session = Session::console(&manual, node);
        assert!(session.execute(&mut manual, node, &text).is_err());
        assert_eq!(manual, before);
        session.execute(&mut manual, node, "enable").unwrap();
        session.execute(&mut manual, node, &text).unwrap();
        book.target(&mut project).submit(node, setting).unwrap();
        assert_eq!(manual, project);
        assert!(
            book.drain(node).iter().any(
                |event| event.display == "netlab import [redacted]" && event.remember.is_none()
            )
        );
    }
}
