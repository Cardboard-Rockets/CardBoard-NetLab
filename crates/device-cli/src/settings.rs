//! Shared typed interpreter for device configuration controls and the NetLab
//! CLI extension. The text frontend parses JSON into the typed command AST.
//! GUI forms send canonical text through the local console bridge, not through
//! the AST mutation interface. The AST has no host paths, foreign device IDs,
//! shell strings or arbitrary project mutations; the topology model validates
//! all settings and the console enforces power and authentication.
use netlab_topology::{
    self as topo, Endpoint, NodeId, Project, aaa, acl, aggregation, dhcp_relay, dhcp_snooping,
    discovery, dtp, eigrp, firewall, ftp, hsrp, http, inspect, ipv6, mail, management, nat, ntp,
    ospf, port_security, remote_console, rip, ripng, routing, snmp, spanning_tree, subinterface,
    svi, syslog, tftp, vlan, voip, vtp, wireless,
};
use serde::{Serialize, de::DeserializeOwned};
use std::net::Ipv4Addr;

// Full virtual HTTP asset manifests can contain hexadecimal data; keep the
// canonical interpreter bounded at the CNL storage budget, not the IOS limit.
pub const MAX_COMMAND_BYTES: usize = 160 * 1024 * 1024;
const MAX_READBACK_BYTES: usize = 64 * 1024;
/// No secret values or malformed JSON are retained in error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Syntax,
    UnknownSetting,
    InvalidValue,
    Permission,
    DeviceOff,
    Rejected,
}
fn decode<T: DeserializeOwned>(source: &str) -> Result<T, Problem> {
    serde_json::from_str(source).map_err(|_| Problem::InvalidValue)
}
fn encode<T: Serialize>(value: T) -> Result<String, Problem> {
    let output = serde_json::to_string(&value).map_err(|_| Problem::InvalidValue)?;
    if output.len() > MAX_READBACK_BYTES {
        return Err(Problem::InvalidValue);
    }
    Ok(output)
}
fn word(input: &str) -> (&str, &str) {
    let input = input.trim_start();
    input
        .split_once(char::is_whitespace)
        .map_or((input, ""), |(word, tail)| (word, tail.trim_start()))
}
fn port(input: &str) -> Result<(u16, &str), Problem> {
    let (port, rest) = word(input);
    Ok((port.parse().map_err(|_| Problem::Syntax)?, rest))
}
fn hidden() -> String {
    "<private configuration; use the local GUI to inspect>".into()
}

// Single descriptor list defines parser, typed interpreter, command encoding,
// GUI submission adapter, help and readback. Only the CLI interpreter mutates
// the typed model; the GUI adapter submits the encoded command to Session.
macro_rules! registry {
    (
        node { $( $node:ident, $nkey:literal, $nmethod:ident, $nsetter:ident, $ntype:ty, $nget:ident, $nread:ident; )* }
        port { $( $iface:ident, $pkey:literal, $pmethod:ident, $psetter:ident, $ptype:ty, $pget:ident, $pread:ident; )* }
    ) => {
        pub enum Setting {
            $( $node($ntype), )*
            $( $iface(u16, $ptype), )*
            Ospf(u16, ospf::Version, Option<ospf::Interface>),
            PhonePower(voip::PowerSource),
            Save,
            Restore,
            Import(String),
        }
        impl Setting {
            pub fn apply(self, project: &mut Project, node: NodeId) -> Result<(), topo::Error> {
                match self {
                    $( Self::$node(value) => project.$nsetter(node, value), )*
                    $( Self::$iface(port, value) => project.$psetter(Endpoint { node, port }, value), )*
                    Self::Ospf(port, version, value) => project.set_running_ospf_interface(Endpoint {node,port},version,value),
                    Self::PhonePower(value) => project.set_phone_power_source(node,value),
                    Self::Save => project.copy_running_to_startup(node),
                    Self::Restore => project.restore_startup(node),
                    Self::Import(source)=>crate::preflight_config(project,node,&source).and_then(|plan|plan.apply(project)).map_err(|_|topo::Error::InvalidSnapshot),
                }
            }
            pub fn parse(key: &str, value: &str) -> Result<Self, Problem> {
                match key {
                    $( $nkey => Ok(Self::$node(decode(value)?)), )*
                    $( $pkey => { let (port, value) = port(value)?; Ok(Self::$iface(port,decode(value)?)) }, )*
                    "ospf" => { let (port, value) = port(value)?; let (version,value)=word(value);
                        let version=match version { "2"=>ospf::Version::V2, "3"=>ospf::Version::V3, _=>return Err(Problem::Syntax) };
                        Ok(Self::Ospf(port,version,decode(value)?)) },
                    "phone-power" => Ok(Self::PhonePower(decode(value)?)),
                    _ => Err(Problem::UnknownSetting),
                }
            }
            /// Actual command text, never for display or history.
            pub fn text_command(&self) -> Result<String, Problem> {
                let text = match self {
                    $( Self::$node(value) => format!("netlab set {} {}",$nkey,serde_json::to_string(value).map_err(|_|Problem::InvalidValue)?), )*
                    $( Self::$iface(port,value) => format!("netlab set {} {port} {}",$pkey,serde_json::to_string(value).map_err(|_|Problem::InvalidValue)?), )*
                    Self::Ospf(port,version,value)=>format!("netlab set ospf {port} {} {}",if *version==ospf::Version::V2{2}else{3},serde_json::to_string(value).map_err(|_|Problem::InvalidValue)?),
                    Self::PhonePower(value)=>format!("netlab set phone-power {}",serde_json::to_string(value).map_err(|_|Problem::InvalidValue)?),
                    Self::Save=>"netlab save".into(),
                    Self::Restore=>"netlab restore".into(),
                    Self::Import(source)=>format!("netlab import {}",serde_json::to_string(source).map_err(|_|Problem::InvalidValue)?),
                };
                if text.len()>MAX_COMMAND_BYTES { return Err(Problem::InvalidValue); }
                Ok(text)
            }
            /// Serialize safe values as the actual CLI input syntax for GUI
            /// event reporting. Secret/material fields are always redacted.
            pub fn display_command(&self) -> String {
                match self {
                    $( Self::$node(value) => format!("netlab set {} {}",$nkey,display_value!($nread,value)), )*
                    $( Self::$iface(port,value) => format!("netlab set {} {port} {}",$pkey,display_value!($pread,value)), )*
                    Self::Ospf(port,version,value)=>format!("netlab set ospf {port} {} {}",if *version==ospf::Version::V2{2}else{3},display_value!(public,value)),
                    Self::PhonePower(value)=>format!("netlab set phone-power {}",display_value!(public,value)),
                    Self::Save=>"netlab save".into(),
                    Self::Restore=>"netlab restore".into(),
                    Self::Import(_)=>"netlab import [redacted]".into(),
                }
            }
        }
        /// Read current values through the same registry. A private setting
        /// never emits credentials, file bytes, or session secrets.
        fn show(project: &Project,node:NodeId,key:&str,args:&str) -> Result<String,Problem> {
            match key {
                $( $nkey => { if !args.is_empty() {return Err(Problem::Syntax)}; read_value!($nread, project.$nget(node,false)) }, )*
                $( $pkey => { let (port,rest)=port(args)?; if !rest.is_empty(){return Err(Problem::Syntax)}; if project.node(node).and_then(|n|n.port(port)).is_none(){return Err(Problem::InvalidValue)}; read_value!($pread,project.$pget(Endpoint{node,port},false)) }, )*
                "ospf" => { let (port,version)=port(args)?; let version=match version {"2"=>ospf::Version::V2,"3"=>ospf::Version::V3,_=>return Err(Problem::Syntax)}; encode(project.ospf_interface(Endpoint{node,port},version,false)) },
                "phone-power"=>{if !args.is_empty(){return Err(Problem::Syntax)};encode(project.phone_power_source(node))},
                _=>Err(Problem::UnknownSetting)
            }
        }
        fn private_setting(key:&str)->bool{
            match key{
                $( $nkey=>is_private!($nread), )*
                $( $pkey=>is_private!($pread), )*
                "ospf"|"phone-power"=>false,
                _=>true,
            }
        }
        pub fn setting_names() -> Vec<&'static str> {
            vec![$($nkey,)* $($pkey,)* "ospf", "phone-power"]
        }
        pub fn help() -> String {
            let mut out = String::from(
                "netlab help | netlab show <setting> [port] | netlab set <setting> [port] <JSON>\n\
                 netlab save | netlab restore | netlab batch [\"<setting> <value>\", ...]\n\
                 netlab import <JSON configuration string>\n\
                 netlab schema <setting> (safe example where available)\n\
                 Port is the zero-based port index; use show interfaces on Router/Switch.\n\
                 JSON null clears optional values; use netlab show as a template.\n\
                 Examples:\n\
                 netlab set host-ipv4 {\"address\":\"192.168.1.10\",\"prefix\":24}\n\
                 netlab set interface-ipv4 0 {\"address\":\"192.168.1.1\",\"prefix\":24}\n\
                 netlab set host-gateway \"192.168.1.1\"\n\
                 netlab set dhcp-client true\n\
                 netlab set port 0 true\n\
                 Device settings:");
            $( out.push_str(concat!("\n  ",$nkey)); )*
            out.push_str("\nPort settings:");
            $( out.push_str(concat!("\n  ",$pkey," <port>")); )*
            out.push_str("\n  ospf <port> <2|3>\n  phone-power\n");
            out
        }
        /// Internal CLI mutations on Project; GUI calls use the console Target
        /// or transactional Draft implementation, which submit actual text.
        pub trait SettingEditor {
            $( fn $nmethod(&mut self, node: NodeId, value: $ntype) -> Result<(), topo::Error>; )*
            $( fn $pmethod(&mut self, at:Endpoint,value:$ptype)->Result<(),topo::Error>; )*
            fn cli_set_running_ospf_interface(&mut self, at:Endpoint,version:ospf::Version,value:Option<ospf::Interface>)->Result<(),topo::Error>;
            fn cli_set_phone_power_source(&mut self,node:NodeId,value:voip::PowerSource)->Result<(),topo::Error>;
            fn cli_copy_running_to_startup(&mut self,node:NodeId)->Result<(),topo::Error>;
            fn cli_restore_startup(&mut self,node:NodeId)->Result<(),topo::Error>;
        }
        impl SettingEditor for Project {
            $( fn $nmethod(&mut self,node:NodeId,value:$ntype)->Result<(),topo::Error>{Setting::$node(value).apply(self,node)} )*
            $( fn $pmethod(&mut self,at:Endpoint,value:$ptype)->Result<(),topo::Error>{Setting::$iface(at.port,value).apply(self,at.node)} )*
            fn cli_set_running_ospf_interface(&mut self,at:Endpoint,version:ospf::Version,value:Option<ospf::Interface>)->Result<(),topo::Error>{Setting::Ospf(at.port,version,value).apply(self,at.node)}
            fn cli_set_phone_power_source(&mut self,node:NodeId,value:voip::PowerSource)->Result<(),topo::Error>{Setting::PhonePower(value).apply(self,node)}
            fn cli_copy_running_to_startup(&mut self,node:NodeId)->Result<(),topo::Error>{Setting::Save.apply(self,node)}
            fn cli_restore_startup(&mut self,node:NodeId)->Result<(),topo::Error>{Setting::Restore.apply(self,node)}
        }
        // GUI forms cannot call Setting::apply: only submit command text.
        impl SettingEditor for super::console::Target<'_> {
            $( fn $nmethod(&mut self,node:NodeId,value:$ntype)->Result<(),topo::Error>{self.submit(node,Setting::$node(value))} )*
            $( fn $pmethod(&mut self,at:Endpoint,value:$ptype)->Result<(),topo::Error>{self.submit(at.node,Setting::$iface(at.port,value))} )*
            fn cli_set_running_ospf_interface(&mut self,at:Endpoint,version:ospf::Version,value:Option<ospf::Interface>)->Result<(),topo::Error>{self.submit(at.node,Setting::Ospf(at.port,version,value))}
            fn cli_set_phone_power_source(&mut self,node:NodeId,value:voip::PowerSource)->Result<(),topo::Error>{self.submit(node,Setting::PhonePower(value))}
            fn cli_copy_running_to_startup(&mut self,node:NodeId)->Result<(),topo::Error>{self.submit(node,Setting::Save)}
            fn cli_restore_startup(&mut self,node:NodeId)->Result<(),topo::Error>{self.submit(node,Setting::Restore)}
        }
        impl SettingEditor for super::console::Draft {
            $( fn $nmethod(&mut self,node:NodeId,value:$ntype)->Result<(),topo::Error>{self.target().submit(node,Setting::$node(value))} )*
            $( fn $pmethod(&mut self,at:Endpoint,value:$ptype)->Result<(),topo::Error>{self.target().submit(at.node,Setting::$iface(at.port,value))} )*
            fn cli_set_running_ospf_interface(&mut self,at:Endpoint,version:ospf::Version,value:Option<ospf::Interface>)->Result<(),topo::Error>{self.target().submit(at.node,Setting::Ospf(at.port,version,value))}
            fn cli_set_phone_power_source(&mut self,node:NodeId,value:voip::PowerSource)->Result<(),topo::Error>{self.target().submit(node,Setting::PhonePower(value))}
            fn cli_copy_running_to_startup(&mut self,node:NodeId)->Result<(),topo::Error>{self.target().submit(node,Setting::Save)}
            fn cli_restore_startup(&mut self,node:NodeId)->Result<(),topo::Error>{self.target().submit(node,Setting::Restore)}
        }
        // Legacy diff helper retained only for old typed interpreter tests;
        // it cannot be used to fabricate production terminal history.
        #[cfg(test)]
        fn diff_commands(before:&Project,after:&Project,node:NodeId)->Vec<String>{
            let mut result=Vec::new();
            if before.node(node).is_none() || after.node(node).is_none(){return result;}
            $( if before.$nget(node,false)!=after.$nget(node,false) {
                result.push(diff_value!($nread,$nkey,after.$nget(node,false)));
            } )*
            if let Some(device)=after.node(node){
                for (port,_) in device.ports().iter(){
                    let at=Endpoint{node,port};
                    $( if before.$pget(at,false)!=after.$pget(at,false){
                        result.push(diff_port!($pread,$pkey,port,after.$pget(at,false)));
                    } )*
                    for version in [ospf::Version::V2,ospf::Version::V3]{
                        let value=after.ospf_interface(at,version,false);
                        if before.ospf_interface(at,version,false)!=value{result.push(Setting::Ospf(port,version,value).display_command());}
                    }
                }
            }
            if before.phone_power_source(node)!=after.phone_power_source(node){
                if let Some(value)=after.phone_power_source(node){result.push(Setting::PhonePower(value).display_command());}
            }
            result
        }
    };
}
macro_rules! is_private {
    (private) => {
        true
    };
    ($other:ident) => {
        false
    };
}
macro_rules! read_value {
    (private,$value:expr) => {{
        let _ = || $value;
        Ok(hidden())
    }};
    (public,$value:expr) => {
        encode($value)
    };
    (defaulted,$value:expr) => {
        encode($value.cloned().unwrap_or_default())
    };
}
macro_rules! display_value {
    (private,$value:expr) => {{
        let _ = $value;
        "[redacted]".to_string()
    }};
    ($kind:ident,$value:expr) => {
        encode($value).unwrap_or_else(|_| "<large setting>".into())
    };
}
#[cfg(test)]
macro_rules! diff_value {
    (private,$name:literal,$value:expr) => {{
        let _ = || $value;
        concat!("netlab set ", $name, " [redacted]").into()
    }};
    (defaulted,$name:literal,$value:expr) => {
        format!(
            "netlab set {} {}",
            $name,
            display_value!(public, $value.cloned().unwrap_or_default())
        )
    };
    (public,$name:literal,$value:expr) => {
        format!("netlab set {} {}", $name, display_value!(public, $value))
    };
}
#[cfg(test)]
macro_rules! diff_port {
    (private,$name:literal,$port:expr,$value:expr) => {{
        let _ = || $value;
        format!("netlab set {} {} [redacted]", $name, $port)
    }};
    ($kind:ident,$name:literal,$port:expr,$value:expr) => {
        format!(
            "netlab set {} {} {}",
            $name,
            $port,
            display_value!($kind, $value)
        )
    };
}
registry! {
    node {
        HostIpv4,"host-ipv4",cli_set_running_host_ipv4,set_running_host_ipv4,Option<topo::HostIpv4>,host_ipv4,public;
        DhcpClient,"dhcp-client",cli_set_running_dhcp_client,set_running_dhcp_client,bool,dhcp_client,public;
        RouterDhcp,"router-dhcp",cli_set_running_router_dhcp,set_running_router_dhcp,topo::RouterDhcp,router_dhcp,defaulted;
        Dns,"dns",cli_set_running_dns_config,set_running_dns_config,Option<topo::DnsConfig>,dns_config,public;
        Http,"http",cli_set_running_http_config,set_running_http_config,Option<http::Config>,http_config,private;
        Ntp,"ntp",cli_set_running_ntp_config,set_running_ntp_config,Option<ntp::Config>,ntp_config,public;
        Snmp,"snmp",cli_set_running_snmp_config,set_running_snmp_config,Option<snmp::Config>,snmp_config,public;
        Aaa,"aaa",cli_set_running_aaa_config,set_running_aaa_config,Option<aaa::Config>,aaa_config,public;
        Management,"management",cli_set_running_management,set_running_management,management::Config,management,private;
        RemoteConsole,"remote-console",cli_set_running_remote_console,set_running_remote_console,Option<remote_console::Config>,remote_console,public;
        Voip,"voip",cli_set_running_voip,set_running_voip,Option<voip::Config>,voip,public;
        Wireless,"wireless",cli_set_running_wireless,set_running_wireless,Option<wireless::Config>,wireless,private;
        Syslog,"syslog",cli_set_running_syslog_config,set_running_syslog_config,Option<syslog::Config>,syslog_config,public;
        Mail,"mail",cli_set_running_mail_config,set_running_mail_config,Option<mail::Config>,mail_config,private;
        Tftp,"tftp",cli_set_running_tftp_config,set_running_tftp_config,Option<tftp::Config>,tftp_config,private;
        Ftp,"ftp",cli_set_running_ftp_config,set_running_ftp_config,Option<ftp::Config>,ftp_config,private;
        SwitchVlan,"switch-vlan",cli_set_running_switch_vlan,set_running_switch_vlan,vlan::SwitchConfig,switch_vlan,defaulted;
        Vtp,"vtp",cli_set_running_vtp,set_running_vtp,Option<vtp::Config>,vtp,public;
        Dtp,"dtp",cli_set_running_dtp,set_running_dtp,dtp::Config,dtp,defaulted;
        SpanningTree,"spanning-tree",cli_set_running_spanning_tree,set_running_spanning_tree,Option<spanning_tree::Config>,spanning_tree,public;
        Aggregation,"aggregation",cli_set_running_aggregation,set_running_aggregation,aggregation::Config,aggregation,defaulted;
        PortSecurity,"port-security",cli_set_running_port_security,set_running_port_security,port_security::Config,port_security,defaulted;
        Discovery,"discovery",cli_set_running_discovery,set_running_discovery,discovery::Config,discovery,defaulted;
        Acl,"acl",cli_set_running_acl,set_running_acl,acl::Config,acl,defaulted;
        Nat,"nat",cli_set_running_nat,set_running_nat,Option<nat::Config>,nat,public;
        DhcpSnooping,"dhcp-snooping",cli_set_running_dhcp_snooping,set_running_dhcp_snooping,Option<dhcp_snooping::Config>,dhcp_snooping,public;
        Firewall,"firewall",cli_set_running_firewall,set_running_firewall,Option<firewall::Config>,firewall,public;
        Inspection,"inspection",cli_set_running_inspection,set_running_inspection,inspect::Config,inspection,defaulted;
        Hostname,"hostname",cli_set_running_hostname,set_running_hostname,Option<String>,device_hostname,public;
        Ipv6Routes,"ipv6-routes",cli_set_running_ipv6_routes,set_running_ipv6_routes,ipv6::RouteTable,ipv6_routes,defaulted;
        Ipv6Gateway,"ipv6-gateway",cli_set_running_ipv6_gateway,set_running_ipv6_gateway,Option<ipv6::HostGateway>,ipv6_gateway,public;
        Subinterfaces,"subinterfaces",cli_set_running_subinterfaces,set_running_subinterfaces,subinterface::Config,subinterfaces,defaulted;
        Svi,"svi",cli_set_running_switch_interfaces,set_running_switch_interfaces,svi::Config,switch_interfaces,defaulted;
        HostDns,"host-dns",cli_set_running_host_dns,set_running_host_dns,Option<Ipv4Addr>,host_dns,public;
        HostGateway,"host-gateway",cli_set_running_host_gateway,set_running_host_gateway,Option<Ipv4Addr>,host_gateway,public;
        StaticRoutes,"static-routes",cli_set_running_static_routes,set_running_static_routes,routing::Table,static_routes,defaulted;
        Rip,"rip",cli_set_running_rip_config,set_running_rip_config,Option<rip::Config>,rip_config,public;
    }
    port {
        Copper,"copper",cli_set_running_copper,set_running_copper,topo::CopperSettings,copper_settings,public;
        Clock,"clock",cli_set_running_clock,set_running_clock,Option<u32>,port_clock,public;
        Port,"port",cli_set_running_port,set_running_port,bool,enabled,public;
        DhcpPool,"dhcp-pool",cli_set_running_dhcp_pool,set_running_dhcp_pool,Option<topo::DhcpPool>,dhcp_pool,public;
        InterfaceIpv4,"interface-ipv4",cli_set_running_interface_ipv4,set_running_interface_ipv4,Option<topo::HostIpv4>,interface_ipv4,public;
        InterfaceIpv6,"interface-ipv6",cli_set_running_interface_ipv6,set_running_interface_ipv6,Option<ipv6::Interface>,interface_ipv6,public;
        Ipv6Discovery,"ipv6-discovery",cli_set_running_ipv6_discovery,set_running_ipv6_discovery,Option<ipv6::Discovery>,ipv6_discovery,public;
        Dhcpv6Dns,"dhcpv6-dns",cli_set_running_dhcpv6_dns,set_running_dhcpv6_dns,Option<ipv6::DhcpDns>,dhcpv6_dns,public;
        Dhcpv6Pool,"dhcpv6-pool",cli_set_running_dhcpv6_pool,set_running_dhcpv6_pool,Option<ipv6::DhcpPool>,dhcpv6_pool,public;
        Ripng,"ripng",cli_set_running_ripng_mode,set_running_ripng_mode,Option<ripng::Mode>,ripng_mode,public;
        Eigrp,"eigrp",cli_set_running_eigrp_interface,set_running_eigrp_interface,Option<eigrp::Interface>,eigrp_interface,public;
        Hsrp,"hsrp",cli_set_running_hsrp_interface,set_running_hsrp_interface,Option<hsrp::Interface>,hsrp_interface,public;
        DhcpRelay,"dhcp-relay",cli_set_running_dhcp_relay,set_running_dhcp_relay,Option<dhcp_relay::Relay>,dhcp_relay,public;
    }
}

pub fn is_command(line: &str) -> bool {
    word(line).0.eq_ignore_ascii_case("netlab")
}
/// Every setting command may carry application data. Never retain the payload,
/// even on invalid syntax or when a user cancels the command.
pub fn redact(line: &str) -> Option<String> {
    // Bound the walk, even when malformed input contains many "do" prefixes.
    let (mut prefix, mut rest) = word(line);
    let mut indirect = false;
    while prefix.eq_ignore_ascii_case("do") {
        indirect = true;
        (prefix, rest) = word(rest);
    }
    let do_prefix = if indirect { "do " } else { "" };
    if !prefix.eq_ignore_ascii_case("netlab") {
        return None;
    }
    let (action, rest) = word(rest);
    if action.eq_ignore_ascii_case("batch") || action.eq_ignore_ascii_case("import") {
        return Some(format!("{do_prefix}netlab {action} [redacted]"));
    }
    if action.eq_ignore_ascii_case("set") {
        let (key, _) = word(rest);
        let canonical = key.to_ascii_lowercase();
        if !private_setting(&canonical) {
            return None;
        }
        let key = if setting_names().contains(&canonical.as_str()) {
            key
        } else {
            "<setting>"
        };
        return Some(format!("{do_prefix}netlab set {key} [redacted]"));
    }
    None
}
fn schema(name: &str) -> Result<String, Problem> {
    let example = match name {
        "host-ipv4" | "interface-ipv4" => r#"{"address":"192.168.1.1","prefix":24}"#.into(),
        "host-gateway" | "host-dns" => r#""192.168.1.1""#.into(),
        "dhcp-client" | "port" => "true".into(),
        "hostname" => r#""R1""#.into(),
        "clock" => "64000".into(),
        "copper" => encode(topo::CopperSettings::default())?,
        "http" => encode(http::Config { enabled:true, ..Default::default() })?,
        "ftp" => encode(ftp::Config { enabled:true, allow_reader:true, allow_writer:true, ..Default::default() })?,
        "tftp" => encode(tftp::Config { enabled:true, allow_writes:true, ..Default::default() })?,
        "management" => encode(management::Config::default())?,
        "mail" => encode(mail::Config::new(false,false, std::iter::empty::<&str>()).ok_or(Problem::InvalidValue)?)?,
        "wireless" => r#"{"role":"AccessPoint","network":"Lab","lesson":"Open","ipv4":{"address":"192.168.10.1","prefix":24}}"#.into(),
        "aaa" => encode(aaa::Config::default())?,
        "snmp" => encode(snmp::Config::default())?,
        "remote-console" => encode(remote_console::Config::new(0,remote_console::Profile::EitherExercise,60))?,
        _ if setting_names().contains(&name) => "Use netlab show <setting> [port] to inspect the current typed value; null clears optional fields. See the NetLab configuration schema in the topology crate for nested fields.".into(),
        _ => return Err(Problem::UnknownSetting),
    };
    Ok(example)
}

/// Local command frontend. The shell's caller provides the authenticated CLI
/// privilege; there is never a host or network request here.
pub fn execute(
    project: &mut Project,
    node: NodeId,
    line: &str,
    can_edit: bool,
) -> Result<String, Problem> {
    if line.len() > MAX_COMMAND_BYTES || line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(Problem::Syntax);
    }
    if project.powered(node) != Some(true) {
        return Err(Problem::DeviceOff);
    }
    let (prefix, rest) = word(line);
    if !prefix.eq_ignore_ascii_case("netlab") {
        return Err(Problem::Syntax);
    }
    let (op, rest) = word(rest);
    let (key, value) = word(rest);
    match op.to_ascii_lowercase().as_str() {
        "" | "help" if rest.is_empty() => Ok(help()),
        "show" => show(project, node, &key.to_ascii_lowercase(), value),
        "schema" if value.is_empty() => schema(&key.to_ascii_lowercase()),
        "batch" => {
            if !can_edit {
                return Err(Problem::Permission);
            }
            let items: Vec<String> = decode(rest)?;
            if items.is_empty() || items.len() > 128 {
                return Err(Problem::Syntax);
            }
            let mut next = project.clone();
            for item in items {
                if item.chars().any(|c| c.is_control() && c != '\t') {
                    return Err(Problem::Syntax);
                }
                let (name, value) = word(&item);
                Setting::parse(&name.to_ascii_lowercase(), value)?
                    .apply(&mut next, node)
                    .map_err(|_| Problem::Rejected)?;
            }
            *project = next;
            Ok("Configuration batch applied.\n".into())
        }
        "set" | "save" | "restore" | "import" => {
            if !can_edit {
                return Err(Problem::Permission);
            }
            let setting = match op.to_ascii_lowercase().as_str() {
                "set" => Setting::parse(&key.to_ascii_lowercase(), value)?,
                "save" if rest.is_empty() => Setting::Save,
                "restore" if rest.is_empty() => Setting::Restore,
                "import" => Setting::Import(decode(rest)?),
                _ => return Err(Problem::Syntax),
            };
            setting
                .apply(project, node)
                .map_err(|_| Problem::Rejected)?;
            Ok("Configuration applied.\n".into())
        }
        _ => Err(Problem::Syntax),
    }
}

/// Completion uses the very same descriptor registry as parsing.
pub fn suggestions(line: &str, can_edit: bool) -> Vec<String> {
    let mut parts: Vec<&str> = line.split_ascii_whitespace().collect();
    let partial = if line.ends_with(char::is_whitespace) {
        ""
    } else {
        parts.pop().unwrap_or("")
    };
    let names = match parts.as_slice() {
        [] => vec!["netlab"],
        [prefix] if prefix.eq_ignore_ascii_case("netlab") => {
            if can_edit {
                vec![
                    "help", "show", "schema", "set", "batch", "save", "restore", "import",
                ]
            } else {
                vec!["help", "show", "schema"]
            }
        }
        [prefix, action]
            if prefix.eq_ignore_ascii_case("netlab")
                && (action.eq_ignore_ascii_case("show")
                    || action.eq_ignore_ascii_case("schema")
                    || can_edit && action.eq_ignore_ascii_case("set")) =>
        {
            setting_names()
        }
        _ => vec![],
    };
    let partial = partial.to_ascii_lowercase();
    names
        .into_iter()
        .filter(|name| name.starts_with(&partial))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mode, Session};

    fn add(p: &mut Project, profile: topo::Profile) -> NodeId {
        let topo::Applied::NodeAdded(id) = p
            .apply(topo::Command::Add {
                profile,
                name: format!("{profile:?}"),
                position: topo::Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual node");
        };
        id
    }

    #[test]
    fn settings_gui_pc_text_and_atomic_batch_equivalent() {
        let mut original = Project::default();
        let pc = add(&mut original, topo::Profile::Computer);
        let mut gui = original.clone();
        let mut cli = original.clone();
        let address = topo::HostIpv4::new("10.0.0.10".parse().unwrap(), 24).unwrap();
        let gateway: Ipv4Addr = "10.0.0.1".parse().unwrap();
        gui.cli_set_running_host_ipv4(pc, Some(address)).unwrap();
        gui.cli_set_running_host_gateway(pc, Some(gateway)).unwrap();
        for setting in [
            Setting::HostIpv4(Some(address)),
            Setting::HostGateway(Some(gateway)),
        ] {
            let text = setting.display_command();
            execute(&mut cli, pc, &text, true).unwrap();
        }
        assert_eq!(gui, cli);
        let before = cli.clone();
        let invalid = r#"netlab batch ["host-ipv4 {\"address\":\"10.0.1.10\",\"prefix\":24}","host-gateway \"10.0.0.1\""]"#;
        assert_eq!(execute(&mut cli, pc, invalid, true), Err(Problem::Rejected));
        assert_eq!(before, cli);
        let good = r#"netlab batch ["host-ipv4 {\"address\":\"10.0.1.10\",\"prefix\":24}","host-gateway \"10.0.1.1\""]"#;
        assert!(execute(&mut cli, pc, good, true).is_ok());
        assert_eq!(
            cli.host_gateway(pc, false),
            Some("10.0.1.1".parse().unwrap())
        );
        assert!(execute(&mut cli, pc, "netlab save", true).is_ok());
        assert_eq!(cli.host_ipv4(pc, false), cli.host_ipv4(pc, true));
        assert!(execute(&mut cli, pc, "netlab set dhcp-client true", true).is_ok());
        assert!(cli.dhcp_client(pc, false));
        assert!(execute(&mut cli, pc, "netlab restore", true).is_ok());
        assert!(!cli.dhcp_client(pc, false));
        // A text command cannot alter another node and cannot use the host shell.
        let before = cli.clone();
        assert_eq!(
            execute(&mut cli, pc, "netlab set host-ipv4  {} ; rm -rf /", true),
            Err(Problem::InvalidValue)
        );
        assert_eq!(before, cli);
    }

    #[test]
    fn settings_router_gui_existing_ios_and_extension_match_privilege() {
        let mut original = Project::default();
        let router = add(&mut original, topo::Profile::Router);
        let address = topo::HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap();
        let at = Endpoint {
            node: router,
            port: 0,
        };
        let mut gui = original.clone();
        gui.cli_set_running_interface_ipv4(at, Some(address))
            .unwrap();
        gui.cli_set_running_port(at, true).unwrap();
        let mut ios = original.clone();
        let mut session = Session::default();
        let command = Setting::InterfaceIpv4(0, Some(address)).display_command();
        assert!(session.execute(&mut ios, router, &command).is_err());
        assert_eq!(ios, original);
        for line in [
            "enable",
            "configure terminal",
            "interface GigabitEthernet0/0",
            "ip address 192.0.2.1 255.255.255.0",
            "no shutdown",
            "end",
        ] {
            session
                .execute(&mut ios, router, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        assert_eq!(gui, ios);
        let mut extension = original.clone();
        assert_eq!(session.mode(), Mode::Privileged);
        session.execute(&mut extension, router, &command).unwrap();
        session
            .execute(&mut extension, router, "netlab set port 0 true")
            .unwrap();
        assert_eq!(gui, extension);
        let log = diff_commands(&original, &gui, router);
        assert!(log.contains(&command));
        let read = session
            .execute(&mut ios, router, "netlab show interface-ipv4 0")
            .unwrap();
        assert_eq!(decode::<topo::HostIpv4>(&read.output).unwrap(), address);
        assert!(
            session
                .suggestions(&ios, router, "netlab set interface-")
                .contains(&"interface-ipv4".to_string())
        );
    }

    #[test]
    fn settings_server_private_payload_and_schema_examples() {
        let mut original = Project::default();
        let server = add(&mut original, topo::Profile::Server);
        let mut cli = original.clone();
        let mut gui = original.clone();
        let ftp_config = ftp::Config {
            enabled: true,
            allow_reader: true,
            allow_writer: false,
            ..Default::default()
        };
        gui.cli_set_running_ftp_config(server, Some(ftp_config.clone()))
            .unwrap();
        let input = format!("netlab set ftp {}", encode(&ftp_config).unwrap());
        let mut session = Session::default();
        session.execute(&mut cli, server, &input).unwrap();
        assert_eq!(cli, gui);
        assert!(
            session
                .execute(&mut cli, server, "netlab show ftp")
                .unwrap()
                .output
                .contains("private")
        );
        assert!(
            diff_commands(&original, &gui, server)
                .iter()
                .any(|text| text == "netlab set ftp [redacted]")
        );
        for field in [
            "http",
            "ftp",
            "tftp",
            "mail",
            "management",
            "wireless",
            "remote-console",
            "snmp",
            "aaa",
        ] {
            let example = schema(field).unwrap();
            assert!(
                Setting::parse(field, &example).is_ok(),
                "{field}: {example}"
            );
        }
        assert!(
            !crate::redact_command("NETLAB SEt wireless {\"passphrase\":\"lesson-secret\"}")
                .contains("lesson-secret")
        );
        assert!(!crate::redact_command("do netlab batch [\"wireless secret\"]").contains("secret"));
        assert!(!crate::redact_command("netlab set lesson-secret").contains("lesson-secret"));
    }
}
