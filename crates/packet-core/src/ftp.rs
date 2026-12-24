//! Bounded FTP control records for NetLab teaching sessions, not host FTP.
//! Every accepted record is a single ASCII line terminated with CRLF.
use netlab_topology::tftp::FileName;
use std::num::NonZeroU16;

pub const CONTROL_PORT: u16 = 21;
pub const MAX_LINE: usize = 160;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LabToken<'a>(&'a str);

impl LabToken<'_> {
    pub fn parse(token: &str) -> Option<LabToken<'_>> {
        (!token.is_empty()
            && token.len() <= 32
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        .then_some(LabToken(token))
    }

    pub const fn as_str(&self) -> &str {
        self.0
    }
}

impl std::fmt::Debug for LabToken<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LabToken([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    User(LabToken<'a>),
    Pass(LabToken<'a>),
    Binary,
    ExtendedPassive,
    NameList,
    Retrieve(FileName<'a>),
    Store(FileName<'a>),
    Quit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    Line,
    Command,
    Argument,
    Reply,
}

fn line(bytes: &[u8]) -> Result<&str, CodecError> {
    if bytes.len() > MAX_LINE {
        return Err(CodecError::Line);
    }
    let body = bytes.strip_suffix(b"\r\n").ok_or(CodecError::Line)?;
    if body.is_empty() || !body.iter().all(|b| (b' '..=b'~').contains(b)) {
        return Err(CodecError::Line);
    }
    std::str::from_utf8(body).map_err(|_| CodecError::Line)
}

impl<'a> Command<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let line = line(bytes)?;
        let (verb, arg) = line
            .split_once(' ')
            .map_or((line, None), |(v, a)| (v, Some(a)));
        let equals = |word: &str| verb.eq_ignore_ascii_case(word);
        if equals("USER") || equals("PASS") {
            let value = arg.and_then(LabToken::parse).ok_or(CodecError::Argument)?;
            return Ok(if equals("USER") {
                Self::User(value)
            } else {
                Self::Pass(value)
            });
        }
        if equals("RETR") || equals("STOR") {
            let name = arg.and_then(FileName::parse).ok_or(CodecError::Argument)?;
            return Ok(if equals("RETR") {
                Self::Retrieve(name)
            } else {
                Self::Store(name)
            });
        }
        if equals("TYPE") {
            return if arg.is_some_and(|s| s.eq_ignore_ascii_case("I")) {
                Ok(Self::Binary)
            } else {
                Err(CodecError::Argument)
            };
        }
        if equals("EPSV") || equals("QUIT") || equals("NLST") {
            return if arg.is_none() {
                Ok(if equals("EPSV") {
                    Self::ExtendedPassive
                } else if equals("NLST") {
                    Self::NameList
                } else {
                    Self::Quit
                })
            } else {
                Err(CodecError::Argument)
            };
        }
        Err(CodecError::Command)
    }

    pub fn encode(self) -> Vec<u8> {
        let (verb, arg) = match &self {
            Self::User(value) => ("USER", Some(value.as_str())),
            Self::Pass(value) => ("PASS", Some(value.as_str())),
            Self::Binary => ("TYPE", Some("I")),
            Self::ExtendedPassive => ("EPSV", None),
            Self::NameList => ("NLST", None),
            Self::Retrieve(name) => ("RETR", Some(name.as_str())),
            Self::Store(name) => ("STOR", Some(name.as_str())),
            Self::Quit => ("QUIT", None),
        };
        arg.map_or_else(|| format!("{verb}\r\n"), |arg| format!("{verb} {arg}\r\n"))
            .into_bytes()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Ready,
    NeedPass,
    Authorized,
    Binary,
    Passive(NonZeroU16),
    OpeningData,
    Completed,
    Goodbye,
    NotAuthorized,
    BadOrder,
    FileUnavailable,
    DataUnavailable,
}

impl Reply {
    fn fixed(self) -> Option<&'static str> {
        Some(match self {
            Self::Ready => "220 NetLab FTP ready",
            Self::NeedPass => "331 Lab token required",
            Self::Authorized => "230 Lab account authorized",
            Self::Binary => "200 Binary transfer mode",
            Self::Passive(_) => return None,
            Self::OpeningData => "150 Opening virtual data channel",
            Self::Completed => "226 Virtual transfer complete",
            Self::Goodbye => "221 Goodbye",
            Self::NotAuthorized => "530 Lab account not authorized",
            Self::BadOrder => "503 Command out of sequence",
            Self::FileUnavailable => "550 Virtual file unavailable",
            Self::DataUnavailable => "425 Virtual data channel unavailable",
        })
    }

    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Passive(port) => {
                format!("229 Entering extended passive mode (|||{port}|)\r\n").into_bytes()
            }
            _ => format!("{}\r\n", self.fixed().expect("fixed reply variant")).into_bytes(),
        }
    }

    /// Understand only replies produced by our virtual peer. Passive mode
    /// provides a port, never a new address or a destination string.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let line = line(bytes)?;
        if let Some(port) = line
            .strip_prefix("229 Entering extended passive mode (|||")
            .and_then(|s| s.strip_suffix("|)"))
        {
            if port.len() > 5 || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(CodecError::Reply);
            }
            return port
                .parse()
                .map(Self::Passive)
                .map_err(|_| CodecError::Reply);
        }
        [
            Self::Ready,
            Self::NeedPass,
            Self::Authorized,
            Self::Binary,
            Self::OpeningData,
            Self::Completed,
            Self::Goodbye,
            Self::NotAuthorized,
            Self::BadOrder,
            Self::FileUnavailable,
            Self::DataUnavailable,
        ]
        .into_iter()
        .find(|reply| reply.fixed() == Some(line))
        .ok_or(CodecError::Reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_commands_round_trip_with_canonical_case() {
        for input in [
            "USER reader",
            "PASS sample",
            "TYPE I",
            "EPSV",
            "NLST",
            "RETR guide.txt",
            "STOR photo.bin",
            "QUIT",
        ] {
            let wire = format!("{input}\r\n");
            let parsed = Command::decode(wire.as_bytes()).unwrap();
            assert_eq!(parsed.encode(), wire.as_bytes());
        }
        assert_eq!(Command::decode(b"type i\r\n"), Ok(Command::Binary));
        assert_eq!(
            Command::decode(b"retr Case.txt\r\n").unwrap().encode(),
            b"RETR Case.txt\r\n"
        );
        assert!(!format!("{:?}", Command::decode(b"PASS sample\r\n").unwrap()).contains("sample"));
    }

    #[test]
    fn rejects_paths_extra_fields_multiline_and_active_mode() {
        for input in [
            "RETR ../a",
            "STOR /a",
            "STOR a/b",
            "STOR a\\b",
            "TYPE A",
            "EPSV ALL",
            "NLST ../",
            "QUIT ",
            "RETR ",
            "USER  a",
            "PASS a b",
        ] {
            let wire = format!("{input}\r\n");
            assert_eq!(
                Command::decode(wire.as_bytes()),
                Err(CodecError::Argument),
                "{input}"
            );
        }
        for input in [
            b"PASV\r\n".as_slice(),
            b"PORT 192,0,2,1,1,1\r\n",
            b"EPRT |1|192.0.2.1|21|\r\n",
        ] {
            assert_eq!(Command::decode(input), Err(CodecError::Command));
        }
        for input in [
            b"QUIT\n".as_slice(),
            b"QUIT\r\nUSER lab\r\n",
            b"USER a\0\r\n",
            b"USER a\xff\r\n",
        ] {
            assert_eq!(Command::decode(input), Err(CodecError::Line));
        }
        let long = format!("RETR {}\r\n", "x".repeat(MAX_LINE));
        assert_eq!(Command::decode(long.as_bytes()), Err(CodecError::Line));
    }

    #[test]
    fn reply_codes_and_passive_port_are_exact_and_bounded() {
        for reply in [
            Reply::Ready,
            Reply::NeedPass,
            Reply::Authorized,
            Reply::Binary,
            Reply::Passive(NonZeroU16::new(65535).unwrap()),
            Reply::OpeningData,
            Reply::Completed,
            Reply::Goodbye,
            Reply::NotAuthorized,
            Reply::BadOrder,
            Reply::FileUnavailable,
            Reply::DataUnavailable,
        ] {
            assert_eq!(Reply::decode(&reply.encode()), Ok(reply));
        }
        for argument in [
            "|||0|",
            "|||65536|",
            "|||09|",
            "|||+4|",
            "||||",
            "|1|192.0.2.2|21|",
        ] {
            let line = format!("229 Entering extended passive mode ({argument})\r\n");
            assert_eq!(Reply::decode(line.as_bytes()), Err(CodecError::Reply));
        }
        assert_eq!(
            Reply::decode(b"226 Unexpected text\r\n"),
            Err(CodecError::Reply)
        );
        assert_eq!(
            Reply::decode(b"220-first\r\n220 second\r\n"),
            Err(CodecError::Line)
        );
    }
}

mod session;
pub use session::{Access, Control, DATA_PORT, Session, Transfer, TransferKind};

mod channel;
pub use channel::{
    ChannelError, ControlChannel, ControlReport, DataOperation, TransferOutcome, TransferReport,
    connect,
};
