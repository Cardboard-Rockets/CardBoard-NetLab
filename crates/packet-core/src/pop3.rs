//! Read-only POP3 teaching subset for NetLab. No host mail or real credentials.
use crate::smtp::{Alias, Message};
use std::num::NonZeroU8;

pub const PORT: u16 = 110;
const MAX_RECORD: usize = 96;
/// Visible fictional exercise marker, not a password for any real account.
const LAB_MARKER: &str = "netlab-offline";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    User(Alias<'a>),
    LabPass,
    RejectedPass,
    Stat,
    List(Option<NonZeroU8>),
    Retrieve(NonZeroU8),
    Quit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntaxError {
    Framing,
    Command,
    Argument,
}

fn index(token: &str) -> Option<NonZeroU8> {
    if token.is_empty()
        || token.len() > 3
        || token.starts_with('0')
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    token.parse().ok()
}

impl<'a> Command<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, SyntaxError> {
        let row = bytes.strip_suffix(b"\r\n").ok_or(SyntaxError::Framing)?;
        if bytes.len() > MAX_RECORD || !row.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(SyntaxError::Framing);
        }
        let row = std::str::from_utf8(row).map_err(|_| SyntaxError::Framing)?;
        let (verb, arg) = row
            .split_once(' ')
            .map_or((row, None), |(v, a)| (v, Some(a)));
        match (verb.to_ascii_uppercase().as_str(), arg) {
            ("USER", Some(user)) => Alias::parse(user)
                .map(Self::User)
                .ok_or(SyntaxError::Argument),
            ("PASS", Some(LAB_MARKER)) => Ok(Self::LabPass),
            ("PASS", Some(other)) if !other.is_empty() && !other.contains(' ') => {
                Ok(Self::RejectedPass)
            }
            ("STAT", None) => Ok(Self::Stat),
            ("LIST", None) => Ok(Self::List(None)),
            ("LIST", Some(n)) => index(n)
                .map(|id| Self::List(Some(id)))
                .ok_or(SyntaxError::Argument),
            ("RETR", Some(n)) => index(n).map(Self::Retrieve).ok_or(SyntaxError::Argument),
            ("QUIT", None) => Ok(Self::Quit),
            ("USER" | "PASS" | "STAT" | "RETR" | "QUIT", _) => Err(SyntaxError::Argument),
            _ => Err(SyntaxError::Command),
        }
    }

    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::User(alias) => format!("USER {}\r\n", alias.address()).into_bytes(),
            Self::LabPass => format!("PASS {LAB_MARKER}\r\n").into_bytes(),
            Self::RejectedPass => b"PASS not-the-lab-marker\r\n".to_vec(),
            Self::Stat => b"STAT\r\n".to_vec(),
            Self::List(None) => b"LIST\r\n".to_vec(),
            Self::List(Some(id)) => format!("LIST {id}\r\n").into_bytes(),
            Self::Retrieve(id) => format!("RETR {id}\r\n").into_bytes(),
            Self::Quit => b"QUIT\r\n".to_vec(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Item {
    id: NonZeroU8,
    octets: usize,
}

impl Item {
    pub const fn id(&self) -> NonZeroU8 {
        self.id
    }

    pub const fn octets(&self) -> usize {
        self.octets
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    UserSelected,
    MailboxOpen,
    Stat { messages: usize, octets: usize },
    Items(Vec<Item>),
    Item(Item),
    Retrieved(Message),
    Goodbye,
    Sequence,
    Unavailable,
    NoMessage,
    Syntax,
    Closed,
}

fn message_octets(message: &Message) -> usize {
    let text = message.body().as_str();
    // "From: " + sender + header CRLF + separator CRLF; each body line uses CRLF.
    10 + message.sender().len() + text.len() + text.lines().count() + 1
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::UserSelected => b"+OK lab mailbox selected\r\n".to_vec(),
            Self::MailboxOpen => b"+OK lab mailbox open\r\n".to_vec(),
            Self::Stat { messages, octets } => format!("+OK {messages} {octets}\r\n").into_bytes(),
            Self::Items(items) => {
                let mut wire = format!("+OK {} messages\r\n", items.len()).into_bytes();
                for item in items {
                    wire.extend_from_slice(format!("{} {}\r\n", item.id, item.octets).as_bytes());
                }
                wire.extend_from_slice(b".\r\n");
                wire
            }
            Self::Item(item) => format!("+OK {} {}\r\n", item.id, item.octets).into_bytes(),
            Self::Retrieved(message) => {
                let mut wire = format!(
                    "+OK {} octets\r\nFrom: {}\r\n\r\n",
                    message_octets(message),
                    message.sender()
                )
                .into_bytes();
                wire.extend(message.body().encode());
                wire
            }
            Self::Goodbye => b"+OK closing lab mailbox\r\n".to_vec(),
            Self::Sequence => b"-ERR command order\r\n".to_vec(),
            Self::Unavailable => b"-ERR mailbox unavailable\r\n".to_vec(),
            Self::NoMessage => b"-ERR no such message\r\n".to_vec(),
            Self::Syntax => b"-ERR invalid command\r\n".to_vec(),
            Self::Closed => b"-ERR session closed\r\n".to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum State {
    #[default]
    Initial,
    Selected {
        correct: bool,
    },
    Open,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    owner: String,
    state: State,
}

impl Session {
    pub fn new(selected_lab_mailbox: Alias<'_>) -> Self {
        Self {
            owner: selected_lab_mailbox.address(),
            state: State::Initial,
        }
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    pub fn receive(&mut self, data: &[u8], mailboxes: &crate::smtp::Mailboxes) -> Reply {
        if self.is_closed() {
            return Reply::Closed;
        }
        let Ok(cmd) = Command::decode(data) else {
            return Reply::Syntax;
        };
        let owner = Alias::parse(&self.owner).expect("owner is a validated lab alias");
        match (cmd, self.state) {
            (Command::Quit, _) => {
                self.state = State::Closed;
                Reply::Goodbye
            }
            (Command::User(alias), State::Initial | State::Selected { .. }) => {
                self.state = State::Selected {
                    correct: alias == owner,
                };
                Reply::UserSelected
            }
            (Command::LabPass | Command::RejectedPass, State::Selected { correct }) => {
                if correct && cmd == Command::LabPass && mailboxes.messages(owner).is_some() {
                    self.state = State::Open;
                    Reply::MailboxOpen
                } else {
                    self.state = State::Initial;
                    Reply::Unavailable
                }
            }
            (command, State::Open) => {
                let Some(messages) = mailboxes.messages(owner) else {
                    return Reply::Unavailable;
                };
                match command {
                    Command::Stat => Reply::Stat {
                        messages: messages.len(),
                        octets: messages.iter().map(message_octets).sum(),
                    },
                    Command::List(None) => Reply::Items(
                        messages
                            .iter()
                            .zip(1_u8..)
                            .map(|(message, n)| Item {
                                id: NonZeroU8::new(n).expect("message IDs start at one"),
                                octets: message_octets(message),
                            })
                            .collect(),
                    ),
                    Command::List(Some(id)) => messages.get(usize::from(id.get()) - 1).map_or(
                        Reply::NoMessage,
                        |message| {
                            Reply::Item(Item {
                                id,
                                octets: message_octets(message),
                            })
                        },
                    ),
                    Command::Retrieve(id) => messages
                        .get(usize::from(id.get()) - 1)
                        .map_or(Reply::NoMessage, |message| {
                            Reply::Retrieved(message.clone())
                        }),
                    _ => Reply::Sequence,
                }
            }
            _ => Reply::Sequence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp::{self, Body, Mailboxes};

    #[test]
    fn exact_bounded_mailbox_commands_have_no_side_effects() {
        let name = Alias::parse("lab@mail.example").unwrap();
        let id = NonZeroU8::new(1).unwrap();
        for cmd in [
            Command::User(name),
            Command::LabPass,
            Command::RejectedPass,
            Command::Stat,
            Command::List(None),
            Command::List(Some(id)),
            Command::Retrieve(id),
            Command::Quit,
        ] {
            assert_eq!(Command::decode(&cmd.encode()), Ok(cmd));
        }
        for bad in [
            b"USER student@real.example\r\n".as_slice(),
            b"LIST 0\r\n",
            b"RETR 001\r\n",
            b"RETR +1\r\n",
            b"RETR 256\r\n",
            b"STAT \r\n",
            b"DELE 1\r\n",
            b"USER a@mail.example\r\nSTAT\r\n",
            b"QUIT\n",
        ] {
            assert!(Command::decode(bad).is_err());
        }
    }

    #[test]
    fn selected_mailbox_read_only_order_and_exact_stuffed_response() {
        let a = Alias::parse("a@mail.example").unwrap();
        let b = Alias::parse("b@mail.example").unwrap();
        let mut boxes = Mailboxes::default();
        for alias in [a, b] {
            boxes.add(alias).unwrap();
        }
        let mut smtp = smtp::Session::new(a);
        for cmd in [
            smtp::Command::Hello,
            smtp::Command::Sender(a),
            smtp::Command::Recipient(b),
            smtp::Command::Data,
        ] {
            smtp.receive(&cmd.encode(), &mut boxes);
        }
        assert_eq!(
            smtp.receive(&Body::parse("A\n.foo").unwrap().encode(), &mut boxes),
            smtp::Reply::Stored
        );
        let before = boxes.clone();
        let mut s = Session::new(b);
        let id = NonZeroU8::new(1).unwrap();
        let mut handle = |command: Command<'_>| s.receive(&command.encode(), &boxes);
        assert_eq!(handle(Command::Retrieve(id)), Reply::Sequence);
        assert_eq!(handle(Command::User(a)), Reply::UserSelected);
        assert_eq!(handle(Command::LabPass), Reply::Unavailable);
        assert_eq!(handle(Command::LabPass), Reply::Sequence);
        assert_eq!(handle(Command::User(b)), Reply::UserSelected);
        assert_eq!(handle(Command::RejectedPass), Reply::Unavailable);
        assert_eq!(handle(Command::User(b)), Reply::UserSelected);
        assert_eq!(handle(Command::LabPass), Reply::MailboxOpen);
        let data = b"From: a@mail.example\r\n\r\nA\r\n.foo\r\n";
        let size = data.len();
        assert_eq!(
            handle(Command::Stat),
            Reply::Stat {
                messages: 1,
                octets: size
            }
        );
        assert_eq!(
            handle(Command::List(None)).encode(),
            format!("+OK 1 messages\r\n1 {size}\r\n.\r\n").as_bytes()
        );
        assert_eq!(
            handle(Command::List(Some(id))).encode(),
            format!("+OK 1 {size}\r\n").as_bytes()
        );
        assert_eq!(
            handle(Command::Retrieve(id)).encode(),
            format!("+OK {size} octets\r\nFrom: a@mail.example\r\n\r\nA\r\n..foo\r\n.\r\n")
                .as_bytes()
        );
        assert_eq!(
            handle(Command::Retrieve(NonZeroU8::new(2).unwrap())),
            Reply::NoMessage
        );
        assert_eq!(handle(Command::Quit), Reply::Goodbye);
        assert_eq!(handle(Command::Stat), Reply::Closed);
        assert_eq!(boxes, before);
    }
}

mod channel;
pub use channel::{Channel, RecordReport, connect};
