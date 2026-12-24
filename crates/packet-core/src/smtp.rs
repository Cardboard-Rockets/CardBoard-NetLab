//! Strict SMTP teaching subset over NetLab's virtual topology only.
pub const PORT: u16 = 25;
pub use netlab_topology::mail::{Alias, DOMAIN};
pub const MAX_BODY: usize = 1024;
const MAX_RECORD: usize = 96;
const MAX_DATA_LINE: usize = 160;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    Hello,
    Sender(Alias<'a>),
    Recipient(Alias<'a>),
    Data,
    Reset,
    Quit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    Framing,
    Command,
    Address,
    Body,
}

impl<'a> Command<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let line = bytes.strip_suffix(b"\r\n").ok_or(CodecError::Framing)?;
        if bytes.len() > MAX_RECORD || !printable(line) {
            return Err(CodecError::Framing);
        }
        let line = std::str::from_utf8(line).map_err(|_| CodecError::Framing)?;
        let (verb, arg) = line.split_once(' ').unwrap_or((line, ""));
        match verb.to_ascii_uppercase().as_str() {
            "HELO" if arg.eq_ignore_ascii_case(DOMAIN) => Ok(Self::Hello),
            "MAIL" => address(arg, "FROM:<").map(Self::Sender),
            "RCPT" => address(arg, "TO:<").map(Self::Recipient),
            "DATA" if line.len() == 4 => Ok(Self::Data),
            "RSET" if line.len() == 4 => Ok(Self::Reset),
            "QUIT" if line.len() == 4 => Ok(Self::Quit),
            _ => Err(CodecError::Command),
        }
    }

    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Hello => format!("HELO {DOMAIN}\r\n").into_bytes(),
            Self::Sender(a) => format!("MAIL FROM:<{}>\r\n", a.address()).into_bytes(),
            Self::Recipient(a) => format!("RCPT TO:<{}>\r\n", a.address()).into_bytes(),
            Self::Data => b"DATA\r\n".to_vec(),
            Self::Reset => b"RSET\r\n".to_vec(),
            Self::Quit => b"QUIT\r\n".to_vec(),
        }
    }
}

fn address<'a>(arg: &'a str, prefix: &str) -> Result<Alias<'a>, CodecError> {
    let (actual, rest) = arg
        .split_at_checked(prefix.len())
        .ok_or(CodecError::Address)?;
    if !actual.eq_ignore_ascii_case(prefix) {
        return Err(CodecError::Address);
    }
    rest.strip_suffix('>')
        .and_then(Alias::parse)
        .ok_or(CodecError::Address)
}

fn printable(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| (b' '..=b'~').contains(b))
}

/// Explicit normalized, printable teaching payload. Not an RFC 5322/MIME message.
/// Reject blank or trailing lines outside a nonempty payload and bound the whole wire envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Body(String);

impl Body {
    pub fn parse(s: &str) -> Option<Self> {
        (!s.is_empty()
            && s.len() <= MAX_BODY
            && s.lines().count() <= 16
            && s.split('\n').all(|line| {
                !line.is_empty() && line.len() <= MAX_DATA_LINE && printable(line.as_bytes())
            }))
        .then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut wire = Vec::new();
        for line in self.0.split('\n') {
            if line.starts_with('.') {
                wire.push(b'.');
            }
            wire.extend_from_slice(line.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b".\r\n");
        wire
    }

    pub fn decode(wire: &[u8]) -> Result<Self, CodecError> {
        if wire.len() > MAX_BODY + 16 * 3 + 3 {
            return Err(CodecError::Body);
        }
        let data = wire.strip_suffix(b"\r\n.\r\n").ok_or(CodecError::Framing)?;
        let data = std::str::from_utf8(data).map_err(|_| CodecError::Body)?;
        let mut plain = String::new();
        for (i, line) in data.split("\r\n").enumerate() {
            let line = if let Some(line) = line.strip_prefix('.') {
                if !line.starts_with('.') {
                    return Err(CodecError::Framing);
                }
                line
            } else {
                line
            };
            if i != 0 {
                plain.push('\n');
            }
            plain.push_str(line);
        }
        Self::parse(&plain).ok_or(CodecError::Body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_synthetic_address_and_command_frames() {
        let dest = Alias::parse("pc-2@mail.example").unwrap();
        assert_eq!(dest.local(), "pc-2");
        for command in [
            Command::Hello,
            Command::Sender(dest),
            Command::Recipient(dest),
            Command::Data,
            Command::Reset,
            Command::Quit,
        ] {
            assert_eq!(Command::decode(&command.encode()), Ok(command));
        }
        for bytes in [
            b"DATA \r\n".as_slice(),
            b"DATA\n",
            b"DATA\r\nQUIT\r\n",
            b"MAIL FROM:<>\r\n",
            b"RCPT TO:<local@external.example>\r\n",
            b"RCPT TO:<X@mail.example>\r\n",
            b"RCPT TO:<pc@mail.example> NOTIFY=SUCCESS\r\n",
            b"HELO external.example\r\n",
            b"AUTH LOGIN\r\n",
        ] {
            assert!(Command::decode(bytes).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn dot_stuffing_and_record_bounds() {
        let body = Body::parse("Hello\n.\n..dots").unwrap();
        assert_eq!(body.encode(), b"Hello\r\n..\r\n...dots\r\n.\r\n");
        assert_eq!(Body::decode(&body.encode()), Ok(body));
        for bytes in [
            b"text\n.\n".as_slice(),
            b"text\r\n.",
            b"text\r\n.\r\nMAIL FROM:<x@mail.example>\r\n.\r\n",
            b".bad\r\n.\r\n",
            b"invalid\x00\r\n.\r\n",
        ] {
            assert!(Body::decode(bytes).is_err());
        }
        assert!(Body::parse(&"x".repeat(MAX_DATA_LINE + 1)).is_none());
        assert!(Body::parse(&format!("{}x", "x\n".repeat(16))).is_none());
        assert!(Body::parse(&format!("{}x", format!("{}\n", "x".repeat(150)).repeat(8))).is_none());
    }
}

mod session;
pub use session::{MailboxError, Mailboxes, Message, Reply, Session};

mod channel;
pub use channel::{Channel, ChannelError, RecordReport, ServerMail, connect};
