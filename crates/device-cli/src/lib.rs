//! An offline command interpreter. It only reads or changes a virtual project.
use netlab_topology::{Endpoint, HostIpv4, Medium, NodeId, Profile, Project};
use std::{fmt::Write as _, net::Ipv4Addr};

const MAX_LINE: usize = 512;
const MAX_TOKENS: usize = 12;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    User,
    Privileged,
    Global,
    Interface(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    InputTooLong,
    TooManyTokens,
    InvalidCharacter,
    UnknownCommand,
    AmbiguousCommand,
    IncompleteCommand,
    UnexpectedArgument,
    InvalidHostname,
    InvalidIpv4,
    InvalidMask,
    UnsupportedInterface,
    InvalidInterface,
    DeviceNotSupported,
    DeviceUnpowered,
    ConfigurationRejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    /// One-based UTF-8 byte column.
    pub column: usize,
}

impl Error {
    const fn new(kind: ErrorKind, column: usize) -> Self {
        Self { kind, column }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub output: String,
}

#[derive(Clone, Debug, Default)]
pub struct Session {
    mode: Mode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Enable,
    Disable,
    Configure,
    Interface,
    Hostname,
    Shutdown,
    EnablePort,
    ShowInterfaces,
    Address,
    ClearAddress,
    Save,
    Reload,
    ShowRunning,
    ShowStartup,
    Exit,
    End,
}

#[derive(Clone, Copy)]
struct Spec {
    words: &'static [&'static str],
    op: Op,
    args: usize,
    modes: u8,
}

const U: u8 = 0b0001;
const P: u8 = 0b0010;
const G: u8 = 0b0100;
const I: u8 = 0b1000;
const REGISTRY: &[Spec] = &[
    Spec {
        words: &["ip", "address"],
        op: Op::Address,
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "address"],
        op: Op::ClearAddress,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["copy", "running-config", "startup-config"],
        op: Op::Save,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["write", "memory"],
        op: Op::Save,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["reload"],
        op: Op::Reload,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["show", "running-config"],
        op: Op::ShowRunning,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["show", "startup-config"],
        op: Op::ShowStartup,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["enable"],
        op: Op::Enable,
        args: 0,
        modes: U,
    },
    Spec {
        words: &["disable"],
        op: Op::Disable,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["configure", "terminal"],
        op: Op::Configure,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["interface"],
        op: Op::Interface,
        args: 1,
        modes: G | I,
    },
    Spec {
        words: &["hostname"],
        op: Op::Hostname,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["shutdown"],
        op: Op::Shutdown,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "shutdown"],
        op: Op::EnablePort,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "interfaces"],
        op: Op::ShowInterfaces,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["exit"],
        op: Op::Exit,
        args: 0,
        modes: U | P | G | I,
    },
    Spec {
        words: &["end"],
        op: Op::End,
        args: 0,
        modes: G | I,
    },
];

impl Mode {
    fn flag(self) -> u8 {
        match self {
            Self::User => U,
            Self::Privileged => P,
            Self::Global => G,
            Self::Interface(_) => I,
        }
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    column: usize,
}

fn tokens(line: &str) -> Result<Vec<Token<'_>>, Error> {
    if line.len() > MAX_LINE {
        return Err(Error::new(ErrorKind::InputTooLong, MAX_LINE + 1));
    }
    if let Some((at, _)) = line
        .char_indices()
        .find(|&(_, c)| c.is_control() && c != '\t')
    {
        return Err(Error::new(ErrorKind::InvalidCharacter, at + 1));
    }
    let from = line.as_ptr() as usize;
    let mut result = Vec::new();
    for word in line.split_ascii_whitespace() {
        let column = word.as_ptr() as usize - from + 1;
        if result.len() >= MAX_TOKENS {
            return Err(Error::new(ErrorKind::TooManyTokens, column));
        }
        result.push(Token { text: word, column });
    }
    Ok(result)
}

fn parse<'a>(
    mode: Mode,
    input: &'a [Token<'a>],
    end: usize,
) -> Result<(Op, &'a [Token<'a>]), Error> {
    let mut specs: Vec<_> = REGISTRY
        .iter()
        .filter(|spec| spec.modes & mode.flag() != 0)
        .collect();
    let mut depth = 0;
    loop {
        if let Some(spec) = specs.iter().find(|spec| spec.words.len() == depth) {
            let count = depth + spec.args;
            if input.len() < count {
                return Err(Error::new(ErrorKind::IncompleteCommand, end));
            }
            if input.len() > count {
                return Err(Error::new(
                    ErrorKind::UnexpectedArgument,
                    input[count].column,
                ));
            }
            return Ok((spec.op, &input[depth..count]));
        }
        let token = input
            .get(depth)
            .ok_or(Error::new(ErrorKind::IncompleteCommand, end))?;
        let normalized = token.text.to_ascii_lowercase();
        let exact = specs.iter().any(|spec| spec.words[depth] == normalized);
        specs.retain(|spec| {
            let word = spec.words[depth];
            if exact {
                word == normalized
            } else {
                word.starts_with(&normalized)
            }
        });
        let Some(first) = specs.first() else {
            return Err(Error::new(ErrorKind::UnknownCommand, token.column));
        };
        if specs
            .iter()
            .any(|other| other.words[depth] != first.words[depth])
        {
            return Err(Error::new(ErrorKind::AmbiguousCommand, token.column));
        }
        depth += 1;
    }
}

fn interfaces(profile: Profile) -> impl Iterator<Item = (u16, &'static str, &'static str, usize)> {
    let mut copper = 0;
    let mut serial = 0;
    profile
        .ports()
        .iter()
        .enumerate()
        .filter_map(move |(port, medium)| {
            let (prefix, short, index) = match medium {
                Medium::Copper => {
                    let idx = copper;
                    copper += 1;
                    ("GigabitEthernet", "g", idx)
                }
                Medium::Serial => {
                    let idx = serial;
                    serial += 1;
                    ("Serial", "s", idx)
                }
                Medium::Console => return None,
            };
            Some((port as u16, prefix, short, index))
        })
}

pub fn interface_name(profile: Profile, port: u16) -> Option<String> {
    interfaces(profile)
        .find(|entry| entry.0 == port)
        .map(|(_, prefix, _, index)| format!("{prefix}0/{index}"))
}

fn resolve_interface(profile: Profile, input: &str) -> Option<u16> {
    interfaces(profile).find_map(|(id, prefix, short, index)| {
        (input.eq_ignore_ascii_case(&format!("{prefix}0/{index}"))
            || input.eq_ignore_ascii_case(&format!("{short}0/{index}")))
        .then_some(id)
    })
}

fn parse_address(address: Token<'_>, mask: Token<'_>) -> Result<HostIpv4, Error> {
    let ipv4 = || Error::new(ErrorKind::InvalidIpv4, address.column);
    let ip = address.text.parse::<Ipv4Addr>().map_err(|_| ipv4())?;
    let invalid_mask = || Error::new(ErrorKind::InvalidMask, mask.column);
    let bits = u32::from(mask.text.parse::<Ipv4Addr>().map_err(|_| invalid_mask())?);
    let prefix = bits.leading_ones();
    if bits.count_ones() != prefix {
        return Err(invalid_mask());
    }
    HostIpv4::new(ip, prefix as u8).map_err(|_| ipv4())
}

fn config_text(project: &Project, device: NodeId, profile: Profile, startup: bool) -> String {
    let mut output = String::new();
    if let Some(name) = project.device_hostname(device, startup) {
        let _ = writeln!(output, "hostname {name}");
    }
    for (port, prefix, _, index) in interfaces(profile) {
        let end = Endpoint { node: device, port };
        let _ = writeln!(output, "interface {prefix}0/{index}");
        if let Some(ip) = project.interface_ipv4(end, startup) {
            let bits = u32::MAX
                .checked_shl(32 - u32::from(ip.prefix()))
                .unwrap_or(0);
            let _ = writeln!(
                output,
                " ip address {} {}",
                ip.address(),
                Ipv4Addr::from(bits)
            );
        }
        let status = if project.enabled(end, startup) == Some(true) {
            "no shutdown"
        } else {
            "shutdown"
        };
        let _ = writeln!(output, " {status}\n exit");
    }
    output
}

impl Session {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn prompt(&self, project: &Project, device: NodeId) -> Option<String> {
        let node = project.node(device)?;
        let name = project.device_hostname(device, false).unwrap_or(&node.name);
        let suffix = match self.mode {
            Mode::User => ">",
            Mode::Privileged => "#",
            Mode::Global => "(config)#",
            Mode::Interface(_) => "(config-if)#",
        };
        Some(format!("{name}{suffix}"))
    }

    pub fn execute(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
    ) -> Result<Reply, Error> {
        let Some(node) = project.node(device) else {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        };
        let profile = node.profile;
        if !matches!(profile, Profile::Router | Profile::Switch) {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        }
        if project.powered(device) == Some(false) {
            return Err(Error::new(ErrorKind::DeviceUnpowered, 1));
        }
        let input = tokens(line)?;
        if input.is_empty() {
            return Ok(Reply::default());
        }
        let (op, argument) = parse(self.mode, &input, line.len() + 1)?;
        let mut reply = Reply::default();
        match op {
            Op::Enable | Op::End => self.mode = Mode::Privileged,
            Op::Disable => self.mode = Mode::User,
            Op::Configure => self.mode = Mode::Global,
            Op::Exit => {
                self.mode = match self.mode {
                    Mode::User | Mode::Privileged => Mode::User,
                    Mode::Global => Mode::Privileged,
                    Mode::Interface(_) => Mode::Global,
                }
            }
            Op::Interface => {
                let arg = argument[0];
                let port = resolve_interface(profile, arg.text)
                    .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))?;
                self.mode = Mode::Interface(port);
            }
            Op::Hostname => {
                let arg = argument[0];
                if !Project::valid_device_hostname(arg.text) {
                    return Err(Error::new(ErrorKind::InvalidHostname, arg.column));
                }
                project
                    .set_running_hostname(device, Some(arg.text.into()))
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
            }
            Op::Address | Op::ClearAddress => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                let end = Endpoint { node: device, port };
                if !project.permits_interface_ipv4(end) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                }
                let value = if op == Op::Address {
                    Some(parse_address(argument[0], argument[1])?)
                } else {
                    None
                };
                project
                    .set_running_interface_ipv4(end, value)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::Save => project
                .copy_running_to_startup(device)
                .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?,
            Op::Reload => {
                project
                    .restore_startup(device)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
                self.mode = Mode::User;
            }
            Op::ShowRunning | Op::ShowStartup => {
                reply.output = config_text(project, device, profile, op == Op::ShowStartup);
            }
            Op::Shutdown | Op::EnablePort => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                project
                    .set_running_port(Endpoint { node: device, port }, op == Op::EnablePort)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::ShowInterfaces => {
                for (port, prefix, _, index) in interfaces(profile) {
                    let endpoint = Endpoint { node: device, port };
                    let admin = if project.enabled(endpoint, false) == Some(true) {
                        "up"
                    } else {
                        "down"
                    };
                    let oper = project.link_state(endpoint);
                    let _ = writeln!(
                        reply.output,
                        "{prefix}0/{index} admin {admin} oper {oper:?}"
                    );
                }
            }
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position};

    fn add(project: &mut Project, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: "Router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device")
        };
        id
    }

    #[test]
    fn aliases_case_modes_and_port_state_use_one_project() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut session = Session::default();
        for line in ["EN", "conf t", "hostname Edge-1", "int G0/0", "shutdown"] {
            session.execute(&mut project, router, line).unwrap();
        }
        let port = Endpoint {
            node: router,
            port: 0,
        };
        assert_eq!(session.mode(), Mode::Interface(0));
        assert_eq!(
            session.prompt(&project, router).as_deref(),
            Some("Edge-1(config-if)#")
        );
        assert_eq!(project.enabled(port, false), Some(false));
        session.execute(&mut project, router, "no shut").unwrap();
        session.execute(&mut project, router, "end").unwrap();
        assert_eq!(project.enabled(port, false), Some(true));
        project.set_running_port(port, false).unwrap();
        let reply = session
            .execute(&mut project, router, "sh int")
            .unwrap()
            .output;
        assert!(reply.contains("GigabitEthernet0/0 admin down"));
        assert!(reply.contains("Serial0/0 admin up"));
    }

    #[test]
    fn invalid_commands_identify_the_column_and_do_not_apply_partial_changes() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Switch);
        let mut session = Session::default();
        let snapshot = project.clone();
        let cases = [
            (" e", ErrorKind::AmbiguousCommand, 2),
            ("show", ErrorKind::IncompleteCommand, 5),
            ("show interfaces extra", ErrorKind::UnexpectedArgument, 17),
            ("hostname Edge", ErrorKind::UnknownCommand, 1),
            ("show\u{001b}", ErrorKind::InvalidCharacter, 5),
        ];
        for (command, kind, column) in cases {
            assert_eq!(
                session.execute(&mut project, device, command),
                Err(Error { kind, column })
            );
            assert_eq!(session.mode(), Mode::User);
            assert_eq!(project, snapshot);
        }
        for line in ["enable", "configure terminal"] {
            session.execute(&mut project, device, line).unwrap();
        }
        assert_eq!(
            session.execute(&mut project, device, "  interface s0/0"),
            Err(Error {
                kind: ErrorKind::InvalidInterface,
                column: 13
            })
        );
        assert_eq!(
            session.execute(&mut project, device, "hostname bad_name"),
            Err(Error {
                kind: ErrorKind::InvalidHostname,
                column: 10
            })
        );
        assert_eq!(session.mode(), Mode::Global);
        assert_eq!(project, snapshot);
    }

    #[test]
    fn router_address_hostname_and_port_restore_together_from_startup() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut session = Session::default();
        for line in [
            "enable",
            "conf t",
            "hostname Edge-A",
            "int g0/0",
            "ip add 10.1.2.3 255.255.255.0",
            "shutdown",
            "end",
            "copy run start",
        ] {
            session.execute(&mut project, router, line).unwrap();
        }
        let port = Endpoint {
            node: router,
            port: 0,
        };
        let startup = session.execute(&mut project, router, "show start").unwrap();
        assert!(startup.output.contains("hostname Edge-A\n"));
        assert!(
            startup
                .output
                .contains(" ip address 10.1.2.3 255.255.255.0\n shutdown")
        );
        for line in ["conf t", "hostname Edge-B", "int g0/0"] {
            session.execute(&mut project, router, line).unwrap();
        }
        let before = project.clone();
        let error = session
            .execute(&mut project, router, "ip address 10.2.3.4 255.0.255.0")
            .unwrap_err();
        assert_eq!(
            error,
            Error {
                kind: ErrorKind::InvalidMask,
                column: 21
            }
        );
        assert_eq!(before, project);
        for line in ["no ip address", "no shutdown", "end", "reload"] {
            session.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(session.mode(), Mode::User);
        assert_eq!(session.prompt(&project, router).as_deref(), Some("Edge-A>"));
        assert_eq!(project.node(router).unwrap().name, "Router");
        assert_eq!(
            project.interface_ipv4(port, false),
            project.interface_ipv4(port, true)
        );
        assert_eq!(project.enabled(port, false), Some(false));
    }

    #[test]
    fn sessions_are_independent_and_power_and_device_kind_are_enforced() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let pc = add(&mut project, Profile::Computer);
        let mut one = Session::default();
        let mut two = Session::default();
        one.execute(&mut project, router, "enable").unwrap();
        assert_eq!(two.mode(), Mode::User);
        assert_eq!(
            two.execute(&mut project, pc, "enable").unwrap_err().kind,
            ErrorKind::DeviceNotSupported
        );
        project.set_power(router, false).unwrap();
        assert_eq!(
            one.execute(&mut project, router, "conf t")
                .unwrap_err()
                .kind,
            ErrorKind::DeviceUnpowered
        );
        assert_eq!(one.mode(), Mode::Privileged);
    }

    #[test]
    fn input_is_bounded_and_host_shell_syntax_is_not_a_command() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let mut session = Session::default();
        let snapshot = project.clone();
        assert_eq!(
            session
                .execute(&mut project, device, &"x".repeat(513))
                .unwrap_err()
                .kind,
            ErrorKind::InputTooLong
        );
        assert_eq!(
            session
                .execute(&mut project, device, &"x ".repeat(13))
                .unwrap_err()
                .kind,
            ErrorKind::TooManyTokens
        );
        assert_eq!(
            session
                .execute(&mut project, device, "show interfaces | wc")
                .unwrap_err()
                .kind,
            ErrorKind::UnexpectedArgument
        );
        assert_eq!(project, snapshot);
    }
}
