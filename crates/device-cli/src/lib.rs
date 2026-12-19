//! An offline command interpreter. It only reads or changes a virtual project.
use netlab_topology::{Command, Endpoint, Medium, NodeId, Profile, Project};
use std::fmt::Write as _;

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
    Exit,
    End,
}

#[derive(Clone, Copy)]
struct Spec {
    words: &'static [&'static str],
    op: Op,
    arg: bool,
    modes: u8,
}

const U: u8 = 0b0001;
const P: u8 = 0b0010;
const G: u8 = 0b0100;
const I: u8 = 0b1000;
const REGISTRY: &[Spec] = &[
    Spec {
        words: &["enable"],
        op: Op::Enable,
        arg: false,
        modes: U,
    },
    Spec {
        words: &["disable"],
        op: Op::Disable,
        arg: false,
        modes: P,
    },
    Spec {
        words: &["configure", "terminal"],
        op: Op::Configure,
        arg: false,
        modes: P,
    },
    Spec {
        words: &["interface"],
        op: Op::Interface,
        arg: true,
        modes: G | I,
    },
    Spec {
        words: &["hostname"],
        op: Op::Hostname,
        arg: true,
        modes: G,
    },
    Spec {
        words: &["shutdown"],
        op: Op::Shutdown,
        arg: false,
        modes: I,
    },
    Spec {
        words: &["no", "shutdown"],
        op: Op::EnablePort,
        arg: false,
        modes: I,
    },
    Spec {
        words: &["show", "interfaces"],
        op: Op::ShowInterfaces,
        arg: false,
        modes: U | P,
    },
    Spec {
        words: &["exit"],
        op: Op::Exit,
        arg: false,
        modes: U | P | G | I,
    },
    Spec {
        words: &["end"],
        op: Op::End,
        arg: false,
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
    input: &[Token<'a>],
    end: usize,
) -> Result<(Op, Option<Token<'a>>), Error> {
    let mut specs: Vec<_> = REGISTRY
        .iter()
        .filter(|spec| spec.modes & mode.flag() != 0)
        .collect();
    let mut depth = 0;
    loop {
        if let Some(spec) = specs.iter().find(|spec| spec.words.len() == depth) {
            let count = depth + usize::from(spec.arg);
            if input.len() < count {
                return Err(Error::new(ErrorKind::IncompleteCommand, end));
            }
            if input.len() > count {
                return Err(Error::new(
                    ErrorKind::UnexpectedArgument,
                    input[count].column,
                ));
            }
            return Ok((spec.op, spec.arg.then(|| input[depth])));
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

fn valid_hostname(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

impl Session {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn prompt(&self, project: &Project, device: NodeId) -> Option<String> {
        let name = &project.node(device)?.name;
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
                let arg = argument.expect("registry requires interface");
                let port = resolve_interface(profile, arg.text)
                    .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))?;
                self.mode = Mode::Interface(port);
            }
            Op::Hostname => {
                let arg = argument.expect("registry requires hostname");
                if !valid_hostname(arg.text) {
                    return Err(Error::new(ErrorKind::InvalidHostname, arg.column));
                }
                project
                    .apply(Command::Rename {
                        node: device,
                        name: arg.text.into(),
                    })
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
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
    use netlab_topology::{Applied, Position};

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
