//! IOS-like local lab access policy and password prompts.
use super::{Error, ErrorKind, Mode, Reply, Session, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    NodeId, Profile, Project,
    management::{self, Config, LineKind, Login, Secret, Transport, User},
};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    EnableSecret(bool),
    EnablePassword(bool),
    Username(bool),
    Line(LineKind),
    Password(bool),
    Login(Login),
    Transport,
    AccessClass(bool),
    Domain(bool),
    Rsa,
    RsaClear,
    SshVersion,
    Gateway(bool),
    Encryption,
    ShowSsh,
}
impl Operation {
    pub(super) fn max_args(self, minimum: usize) -> usize {
        match self {
            Self::EnableSecret(true) | Self::EnablePassword(true) | Self::Password(true) => 2,
            Self::Username(true) => 7,
            Self::Line(LineKind::Vty) => 2,
            Self::Transport => 2,
            Self::Rsa => 4,
            _ => minimum,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum Pending {
    Username,
    LocalPassword(String),
    LinePassword,
    Enable,
    Rsa,
}
impl Pending {
    pub(super) fn prompt(&self) -> &'static str {
        match self {
            Self::Username => "Username:",
            Self::Rsa => "How many bits in the modulus [1024]?",
            _ => "Password:",
        }
    }
    pub(super) fn secret(&self) -> bool {
        matches!(
            self,
            Self::LocalPassword(_) | Self::LinePassword | Self::Enable
        )
    }
}

pub(super) fn config(project: &Project, device: NodeId) -> Config {
    project
        .management(device, false)
        .cloned()
        .unwrap_or_default()
}
pub(super) fn pending_console(project: &Project, device: NodeId) -> Option<Pending> {
    match config(project, device).console.login {
        Login::None => None,
        Login::Password => Some(Pending::LinePassword),
        Login::Local => Some(Pending::Username),
    }
}
pub(super) fn prompt_input(
    session: &mut Session,
    project: &mut Project,
    device: NodeId,
    line: &str,
) -> Result<Option<Reply>, Error> {
    let Some(pending) = session.auth_pending.take() else {
        return Ok(None);
    };
    let config = config(project, device);
    let value = line.trim();
    let mut reply = Reply::default();
    match pending {
        Pending::Username => {
            if !management::valid_name(value) {
                session.auth_pending = Some(Pending::Username);
            } else {
                session.auth_pending = Some(Pending::LocalPassword(value.to_owned()));
            }
        }
        Pending::LocalPassword(user) => {
            if let Some(privilege) = config.authenticate(LineKind::Console, &user, value) {
                session.mode = if privilege == 15 {
                    Mode::Privileged
                } else {
                    Mode::User
                };
            } else {
                session.auth_pending = Some(Pending::Username);
                reply.output = "% Login invalid\n".into();
            }
        }
        Pending::LinePassword => {
            if config.authenticate(LineKind::Console, "", value).is_none() {
                session.auth_pending = Some(Pending::LinePassword);
                reply.output = "% Login invalid\n".into();
            } else {
                session.mode = Mode::User;
            }
        }
        Pending::Enable => {
            if config
                .enable_credential()
                .is_some_and(|secret| secret.matches(value))
            {
                session.mode = Mode::Privileged;
            } else {
                reply.output = "% Access denied\n".into();
            }
        }
        Pending::Rsa => {
            let bits = if value.is_empty() {
                Some(1024)
            } else {
                value.parse::<u16>().ok()
            };
            if !bits.is_some_and(|bits| (512..=4096).contains(&bits)) {
                reply.output = "% Invalid modulus (512–4096)\n".into();
                session.auth_pending = Some(Pending::Rsa);
            } else {
                let mut next = config;
                next.ssh_keys = true;
                store(project, device, next, 1)?;
                reply.output = "% Virtual RSA key configured\n".into();
            }
        }
    }
    Ok(Some(reply))
}

fn err(kind: ErrorKind, column: usize) -> Error {
    Error::new(kind, column)
}
fn reject(column: usize) -> Error {
    err(ErrorKind::ConfigurationRejected, column)
}
fn store(project: &mut Project, device: NodeId, next: Config, column: usize) -> Result<(), Error> {
    project
        .cli_set_running_management(device, next)
        .map_err(|_| reject(column))
}
fn secret(args: &[Token<'_>], column: usize) -> Result<Secret, Error> {
    match args {
        [value] => Secret::from_password(value.text),
        [kind, value] if kind.text.eq_ignore_ascii_case("nlhash") => {
            Secret::from_digest(value.text)
        }
        [kind, value] if kind.text == "0" => Secret::from_password(value.text),
        _ => None,
    }
    .ok_or_else(|| reject(column))
}
fn line_mode(mode: Mode, column: usize) -> Result<LineKind, Error> {
    match mode {
        Mode::Line(kind) => Ok(kind),
        _ => Err(reject(column)),
    }
}
pub(super) fn execute(
    session: &mut Session,
    project: &mut Project,
    device: NodeId,
    operation: Operation,
    args: &[Token<'_>],
    column: usize,
) -> Result<Reply, Error> {
    let mut next = config(project, device);
    let mut reply = Reply::default();
    let is = |token: Token<'_>, value: &str| token.text.eq_ignore_ascii_case(value);
    match operation {
        Operation::EnableSecret(set) => {
            next.enable_secret = if set {
                Some(secret(args, column)?)
            } else {
                None
            }
        }
        Operation::EnablePassword(set) => {
            next.enable_password = if set {
                Some(secret(args, column)?)
            } else {
                None
            };
        }
        Operation::Username(false) => {
            next.users.remove(args[0].text);
        }
        Operation::Username(true) => {
            let name = args[0].text;
            if !management::valid_name(name) {
                return Err(reject(column));
            }
            let mut rest = &args[1..];
            let mut privilege = 1;
            if rest.first().is_some_and(|value| is(*value, "privilege")) {
                privilege = rest
                    .get(1)
                    .and_then(|v| v.text.parse::<u8>().ok())
                    .filter(|v| *v <= 15)
                    .ok_or_else(|| reject(column))?;
                rest = &rest[2..];
            }
            if !rest
                .first()
                .is_some_and(|value| is(*value, "password") || is(*value, "secret"))
            {
                return Err(reject(column));
            }
            next.users.insert(
                name.to_owned(),
                User {
                    privilege,
                    password: secret(&rest[1..], column)?,
                },
            );
        }
        Operation::Line(kind) => {
            let selected = match kind {
                LineKind::Console if args.len() == 1 && args[0].text == "0" => LineKind::Console,
                LineKind::Aux
                    if args.len() == 1
                        && args[0].text == "0"
                        && project
                            .node(device)
                            .is_some_and(|device| device.profile == Profile::Router) =>
                {
                    LineKind::Aux
                }
                LineKind::Vty => {
                    let first = args[0].text.parse::<u8>().map_err(|_| reject(column))?;
                    let last = if let Some(token) = args.get(1) {
                        token.text.parse::<u8>().map_err(|_| reject(column))?
                    } else {
                        first
                    };
                    if first > last || last > 15 {
                        return Err(reject(column));
                    }
                    LineKind::VtyRange { first, last }
                }
                _ => return Err(reject(column)),
            };
            session.mode = Mode::Line(selected);
            return Ok(reply);
        }
        Operation::Password(set) => {
            let value = if set {
                Some(secret(args, column)?)
            } else {
                None
            };
            if !next.edit_line(line_mode(session.mode, column)?, |line| {
                line.password = value.clone()
            }) {
                return Err(reject(column));
            }
        }
        Operation::Login(login) => {
            if !next.edit_line(line_mode(session.mode, column)?, |line| line.login = login) {
                return Err(reject(column));
            }
        }
        Operation::Transport => {
            let value = match args {
                [v] if is(*v, "ssh") => Transport::Ssh,
                [v] if is(*v, "telnet") => Transport::Telnet,
                [v] if is(*v, "all") => Transport::Both,
                [v] if is(*v, "none") => Transport::None,
                [a, b]
                    if (is(*a, "ssh") && is(*b, "telnet"))
                        || (is(*a, "telnet") && is(*b, "ssh")) =>
                {
                    Transport::Both
                }
                _ => return Err(reject(column)),
            };
            if !next.edit_vty(line_mode(session.mode, column)?, |policy| {
                policy.transport = value
            }) {
                return Err(reject(column));
            }
        }
        Operation::AccessClass(set) => {
            if !is(args[1], "in") || !management::valid_name(args[0].text) {
                return Err(reject(column));
            }
            let value = set.then(|| args[0].text.to_owned());
            if !next.edit_vty(line_mode(session.mode, column)?, |policy| {
                policy.access_class = value.clone()
            }) {
                return Err(reject(column));
            }
        }
        Operation::Domain(set) => {
            next.domain = set.then(|| args[0].text.to_owned());
            if !set {
                next.ssh_keys = false;
            }
        }
        Operation::Rsa => {
            if next.domain.is_none() {
                reply.output =
                    "% Configure ip domain-name before generating a virtual key\n".into();
                return Ok(reply);
            }
            if args.is_empty() {
                session.auth_pending = Some(Pending::Rsa);
                return Ok(reply);
            }
            let bits = match args {
                [modulus, bits] if is(*modulus, "modulus") => Some(bits.text),
                [general, modulus, bits]
                    if is(*general, "general-keys") && is(*modulus, "modulus") =>
                {
                    Some(bits.text)
                }
                _ => None,
            };
            if !bits
                .and_then(|v| v.parse::<u16>().ok())
                .is_some_and(|v| (512..=4096).contains(&v))
            {
                return Err(reject(column));
            }
            next.ssh_keys = true;
            reply.output = "% Virtual RSA key configured\n".into();
        }
        Operation::RsaClear => next.ssh_keys = false,
        Operation::SshVersion => {
            if args[0].text != "2" {
                return Err(reject(column));
            }
            reply.output = "Virtual SSH version 2 selected\n".into();
        }
        Operation::Gateway(set) => {
            if project
                .node(device)
                .is_none_or(|node| node.profile != Profile::Switch)
            {
                return Err(reject(column));
            }
            next.gateway = if set {
                Some(super::parse_ipv4(args[0])?)
            } else {
                None
            };
        }
        Operation::Encryption => {
            reply.output = "Lab passwords are stored as digests, not plaintext.\n".into();
            return Ok(reply);
        }
        Operation::ShowSsh => {
            let _ = writeln!(
                reply.output,
                "Virtual SSH v2: {} (lab transport, not real SSH encryption)",
                if next.remote_enabled(management::Protocol::Ssh) {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            return Ok(reply);
        }
    }
    store(project, device, next, column)?;
    Ok(reply)
}

pub(super) fn write_config(output: &mut String, config: &Config) {
    if let Some(password) = &config.enable_password {
        let _ = writeln!(output, "enable password nlhash {}", password.digest());
    }
    if let Some(secret) = &config.enable_secret {
        let _ = writeln!(output, "enable secret nlhash {}", secret.digest());
    }
    for (name, user) in &config.users {
        let _ = writeln!(
            output,
            "username {name} privilege {} secret nlhash {}",
            user.privilege,
            user.password.digest()
        );
    }
    if let Some(domain) = &config.domain {
        let _ = writeln!(output, "ip domain-name {domain}");
    }
    if config.ssh_keys && config.domain.is_some() {
        let _ = writeln!(output, "crypto key generate rsa modulus 1024");
    }
    if let Some(gateway) = config.gateway {
        let _ = writeln!(output, "ip default-gateway {gateway}");
    }
    let write_line = |output: &mut String, line: &management::Line| {
        if let Some(password) = &line.password {
            let _ = writeln!(output, " password nlhash {}", password.digest());
        }
        let _ = writeln!(
            output,
            " {}",
            match line.login {
                Login::None => "no login",
                Login::Password => "login",
                Login::Local => "login local",
            }
        );
    };
    output.push_str("line console 0\n");
    write_line(output, &config.console);
    output.push_str(" exit\n");
    if config.aux != management::Line::default() {
        output.push_str("line aux 0\n");
        write_line(output, &config.aux);
        output.push_str(" exit\n");
    }
    let mut first = 0;
    while first <= 15 {
        let Some(policy) = config.vty_policy(first) else {
            break;
        };
        let mut last = first;
        while last < 15 && config.vty_policy(last + 1).as_ref() == Some(&policy) {
            last += 1;
        }
        let _ = writeln!(output, "line vty {first} {last}");
        write_line(output, &policy.line);
        let _ = writeln!(
            output,
            " transport input {}",
            match policy.transport {
                Transport::None => "none",
                Transport::Telnet => "telnet",
                Transport::Ssh => "ssh",
                Transport::Both => "ssh telnet",
            }
        );
        if let Some(acl) = &policy.access_class {
            let _ = writeln!(output, " access-class {acl} in");
        }
        output.push_str(" exit\n");
        first = last + 1;
    }
}

/// Password configuration commands never enter the interactive history or
/// transcript in cleartext (including when pasted or mistyped).
pub fn redact_command(line: &str) -> String {
    if let Some(redacted) = super::settings::redact(line) {
        return redacted;
    }
    let words: Vec<_> = line.split_ascii_whitespace().collect();
    let lower: Vec<_> = words.iter().map(|word| word.to_ascii_lowercase()).collect();
    let index = if lower
        .first()
        .is_some_and(|word| "password".starts_with(word))
    {
        Some(1)
    } else if lower.first().is_some_and(|word| "enable".starts_with(word))
        && lower
            .get(1)
            .is_some_and(|word| "secret".starts_with(word) || "password".starts_with(word))
    {
        Some(2)
    } else if lower
        .first()
        .is_some_and(|word| "username".starts_with(word))
    {
        lower
            .iter()
            .position(|word| "secret".starts_with(word) || "password".starts_with(word))
            .map(|i| i + 1)
    } else {
        None
    };
    if let Some(index) = index
        && words.len() > index
    {
        return format!("{} [redacted]", words[..index].join(" "));
    }
    line.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn management_line_password_enable_and_export_roundtrip() {
        let mut project = Project::default();
        let device = super::super::tests::add(&mut project, Profile::Router);
        let mut session = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "enable secret laboratory",
            "username admin privilege 15 secret test-admin",
            "line console 0",
            "password test-console",
            "login",
            "exit",
            "ip domain-name example.lab",
            "crypto key generate rsa modulus 1024",
            "line vty 0 4",
            "login local",
            "transport input ssh telnet",
            "access-class 10 in",
            "exit",
            "access-list 10 permit any",
            "end",
        ] {
            session
                .execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let cfg = project.management(device, false).unwrap();
        assert_eq!(cfg.transport, Transport::Both);
        assert!(cfg.remote_enabled(management::Protocol::Ssh));
        assert_eq!(cfg.access_class.as_deref(), Some("10"));
        assert_eq!(
            cfg.authenticate(LineKind::Vty, "admin", "test-admin"),
            Some(15)
        );
        let running = super::super::export_config(&project, device, false).unwrap();
        assert!(!running.contains("laboratory"));
        assert!(!running.contains("test-console"));
        let plan = super::super::preflight_config(&project, device, &running).unwrap();
        let mut restored = project.clone();
        plan.apply(&mut restored).unwrap();
        assert_eq!(
            restored.management(device, false),
            project.management(device, false)
        );
        let mut console = Session::console(&project, device);
        assert!(console.secret_input());
        console.execute(&mut project, device, "wrong").unwrap();
        assert!(console.secret_input());
        console
            .execute(&mut project, device, "test-console")
            .unwrap();
        assert_eq!(console.mode(), Mode::User);
        console.execute(&mut project, device, "enable").unwrap();
        assert!(console.secret_input());
        console.execute(&mut project, device, "wrong").unwrap();
        assert_eq!(console.mode(), Mode::User);
        console.execute(&mut project, device, "enable").unwrap();
        console.execute(&mut project, device, "laboratory").unwrap();
        assert_eq!(console.mode(), Mode::Privileged);
        assert!(!redact_command("ena sec laboratory").contains("laboratory"));
        assert!(!redact_command("user admin sec test-admin").contains("test-admin"));
    }

    #[test]
    fn management_switch_named_acl_svi_and_classful_mask() {
        let mut project = Project::default();
        let device = super::super::tests::add(&mut project, Profile::Switch);
        let mut session = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "ip access-list standard ADMINS",
            "permit host 10.0.0.10",
            "exit",
            "interface vlan 1",
            "ip address 10.0.0.1",
            "no shutdown",
            "exit",
            "line vty 0 15",
            "password test-vty",
            "login",
            "access-class ADMINS in",
            "end",
        ] {
            session
                .execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        assert_eq!(
            project
                .switch_interfaces(device, false)
                .unwrap()
                .get(netlab_topology::vlan::Id::DEFAULT)
                .unwrap()
                .ipv4
                .prefix(),
            8
        );
        assert_eq!(
            project
                .management(device, false)
                .unwrap()
                .access_class
                .as_deref(),
            Some("ADMINS")
        );
    }
    #[test]
    fn separate_enable_password_secret_precedence_and_vty_ranges_roundtrip() {
        let mut project = Project::default();
        let device = super::super::tests::add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "enable password test-enable",
            "enable secret test-secret",
            "line aux 0",
            "password test-aux",
            "login",
            "exit",
            "line vty 0 4",
            "password test-vty",
            "login",
            "access-class 1 in",
            "exit",
            "line vty 5 15",
            "login",
            "exit",
        ] {
            cli.execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let cfg = project.management(device, false).unwrap();
        assert!(cfg.enable_credential().unwrap().matches("test-secret"));
        assert!(cfg.enable_password.as_ref().unwrap().matches("test-enable"));
        assert!(cfg.aux.password.as_ref().unwrap().matches("test-aux"));
        for index in 0..=15 {
            let policy = cfg.vty_policy(index).unwrap();
            assert_eq!(policy.access_class.as_deref(), (index <= 4).then_some("1"));
            assert_eq!(policy.line.password.is_some(), index <= 4);
            assert_eq!(policy.line.login, Login::Password);
        }
        let before = project.clone();
        assert!(
            cli.execute(&mut project, device, "line vty 0 garbage")
                .is_err()
        );
        assert_eq!(project, before);
        let text = super::super::export_config(&project, device, false).unwrap();
        assert!(text.contains("enable password nlhash"));
        assert!(text.contains("enable secret nlhash"));
        assert!(text.contains("line vty 0 4"));
        assert!(text.contains("line vty 5 15"));
        assert!(!text.contains("test-vty"));
        let plan = super::super::preflight_config(&project, device, &text).unwrap();
        let mut restored = project.clone();
        plan.apply(&mut restored).unwrap();
        assert_eq!(restored, project);
        cli.execute(&mut project, device, "end").unwrap();
        cli.execute(&mut project, device, "disable").unwrap();
        cli.execute(&mut project, device, "enable").unwrap();
        assert!(cli.secret_input());
        cli.execute(&mut project, device, "test-enable").unwrap();
        assert_eq!(cli.mode(), Mode::User);
        cli.execute(&mut project, device, "enable").unwrap();
        cli.execute(&mut project, device, "test-secret").unwrap();
        cli.execute(&mut project, device, "configure terminal")
            .unwrap();
        cli.execute(&mut project, device, "no enable secret")
            .unwrap();
        cli.execute(&mut project, device, "end").unwrap();
        cli.execute(&mut project, device, "disable").unwrap();
        cli.execute(&mut project, device, "enable").unwrap();
        cli.execute(&mut project, device, "test-enable").unwrap();
        assert_eq!(cli.mode(), Mode::Privileged);
    }
    #[test]
    fn svi_description_matches_cisco_compact_interface_name_and_roundtrip() {
        let mut project = Project::default();
        let device = super::super::tests::add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "interface Vlan1",
            "description lan",
            "ip address 192.168.44.55 255.255.255.0",
            "no shutdown",
            "exit",
            "end",
            "write memory",
        ] {
            cli.execute(&mut project, device, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let vlan = netlab_topology::vlan::Id::DEFAULT;
        assert_eq!(project.svi_description(device, vlan, false), Some("lan"));
        assert_eq!(project.svi_description(device, vlan, true), Some("lan"));
        let text = super::super::export_config(&project, device, false).unwrap();
        assert!(text.contains("description lan"));
        let plan = super::super::preflight_config(&project, device, &text).unwrap();
        let mut restored = project.clone();
        plan.apply(&mut restored).unwrap();
        assert_eq!(restored, project);
        for line in [
            "configure terminal",
            "interface Vlan1",
            "no description",
            "exit",
            "end",
        ] {
            cli.execute(&mut project, device, line).unwrap();
        }
        assert!(project.svi_description(device, vlan, false).is_none());
        assert_eq!(project.svi_description(device, vlan, true), Some("lan"));
    }
}
