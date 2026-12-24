use super::{Alias, Body, Command};
use std::collections::BTreeMap;

use netlab_topology::mail::MAX_MAILBOXES;
const MAX_MESSAGES_PER_BOX: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    sender: String,
    body: Body,
}

impl Message {
    pub fn sender(&self) -> &str {
        &self.sender
    }

    pub const fn body(&self) -> &Body {
        &self.body
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxError {
    Duplicate,
    Limit,
}

/// Lab-only volatile message store. Never part of the project archive.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Mailboxes(BTreeMap<String, Vec<Message>>);

impl Mailboxes {
    pub fn add(&mut self, alias: Alias<'_>) -> Result<(), MailboxError> {
        if self.0.contains_key(alias.local()) {
            return Err(MailboxError::Duplicate);
        }
        if self.0.len() == MAX_MAILBOXES {
            return Err(MailboxError::Limit);
        }
        self.0.insert(alias.local().to_owned(), Vec::new());
        Ok(())
    }

    pub fn messages(&self, alias: Alias<'_>) -> Option<&[Message]> {
        self.0.get(alias.local()).map(Vec::as_slice)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Ok,
    StartData,
    Stored,
    Goodbye,
    Syntax,
    Sequence,
    UnknownMailbox,
    InboxFull,
    InvalidBody,
    Closed,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
enum State {
    #[default]
    Connected,
    Ready,
    Sender(String),
    Envelope {
        from: String,
        to: String,
    },
    Receiving {
        from: String,
        to: String,
    },
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Session {
    origin: String,
    state: State,
}

impl Session {
    /// Origin is a configured fictional mailbox selected by the simulator,
    /// not a user-provided account or authority over any external system.
    pub fn new(origin: Alias<'_>) -> Self {
        Self {
            origin: origin.local().to_owned(),
            state: State::Connected,
        }
    }

    /// Take one complete logical record. After DATA the record must be the
    /// entire dot-terminated body, never a command. Invalid bodies reset the
    /// transaction so a fresh envelope is required.
    pub fn receive(&mut self, record: &[u8], boxes: &mut Mailboxes) -> Reply {
        if self.state == State::Closed {
            return Reply::Closed;
        }
        if matches!(self.state, State::Receiving { .. }) {
            return self.receive_body(record, boxes);
        }
        let Ok(command) = Command::decode(record) else {
            return Reply::Syntax;
        };
        match (command, &self.state) {
            (Command::Quit, _) => {
                self.state = State::Closed;
                Reply::Goodbye
            }
            (Command::Hello, _) => {
                self.state = State::Ready;
                Reply::Ok
            }
            (Command::Reset, state) if *state != State::Connected => {
                self.state = State::Ready;
                Reply::Ok
            }
            (Command::Sender(alias), State::Ready) => {
                if alias.local() != self.origin || boxes.messages(alias).is_none() {
                    return Reply::UnknownMailbox;
                }
                self.state = State::Sender(alias.local().to_owned());
                Reply::Ok
            }
            (Command::Recipient(alias), State::Sender(from)) => {
                if boxes.messages(alias).is_none() {
                    return Reply::UnknownMailbox;
                }
                self.state = State::Envelope {
                    from: from.clone(),
                    to: alias.local().to_owned(),
                };
                Reply::Ok
            }
            (Command::Data, State::Envelope { from, to }) => {
                self.state = State::Receiving {
                    from: from.clone(),
                    to: to.clone(),
                };
                Reply::StartData
            }
            _ => Reply::Sequence,
        }
    }

    fn receive_body(&mut self, record: &[u8], boxes: &mut Mailboxes) -> Reply {
        let State::Receiving { from, to } = std::mem::replace(&mut self.state, State::Ready) else {
            unreachable!("receive_body is private and used only in Receiving")
        };
        let Ok(body) = Body::decode(record) else {
            return Reply::InvalidBody;
        };
        if !boxes.0.contains_key(&from) {
            return Reply::UnknownMailbox;
        }
        let Some(inbox) = boxes.0.get_mut(&to) else {
            return Reply::UnknownMailbox;
        };
        if inbox.len() >= MAX_MESSAGES_PER_BOX {
            return Reply::InboxFull;
        }
        inbox.push(Message {
            sender: format!("{from}@{}", super::DOMAIN),
            body,
        });
        Reply::Stored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> (Alias<'static>, Alias<'static>, Mailboxes, Session) {
        let a = Alias::parse("pc-a@mail.example").unwrap();
        let b = Alias::parse("pc-b@mail.example").unwrap();
        let mut boxes = Mailboxes::default();
        boxes.add(a).unwrap();
        boxes.add(b).unwrap();
        (a, b, boxes, Session::new(a))
    }

    fn envelope(session: &mut Session, boxes: &mut Mailboxes, from: Alias<'_>, to: Alias<'_>) {
        for command in [Command::Sender(from), Command::Recipient(to)] {
            assert_eq!(session.receive(&command.encode(), boxes), Reply::Ok);
        }
        assert_eq!(
            session.receive(&Command::Data.encode(), boxes),
            Reply::StartData
        );
    }

    #[test]
    fn binds_sender_and_delivers_only_once_after_valid_data() {
        let (a, b, mut boxes, mut s) = lab();
        assert_eq!(
            s.receive(&Command::Data.encode(), &mut boxes),
            Reply::Sequence
        );
        assert_eq!(s.receive(&Command::Hello.encode(), &mut boxes), Reply::Ok);
        assert_eq!(
            s.receive(&Command::Sender(b).encode(), &mut boxes),
            Reply::UnknownMailbox
        );
        let unknown = Alias::parse("missing@mail.example").unwrap();
        assert_eq!(
            s.receive(&Command::Sender(a).encode(), &mut boxes),
            Reply::Ok
        );
        assert_eq!(
            s.receive(&Command::Recipient(unknown).encode(), &mut boxes),
            Reply::UnknownMailbox
        );
        assert_eq!(s.receive(&Command::Reset.encode(), &mut boxes), Reply::Ok);
        envelope(&mut s, &mut boxes, a, b);
        assert_eq!(s.receive(b"QUIT\r\n", &mut boxes), Reply::InvalidBody);
        assert_eq!(boxes.messages(b).unwrap().len(), 0);
        envelope(&mut s, &mut boxes, a, b);
        let body = Body::parse("Lab message\n.leading dot").unwrap();
        assert_eq!(s.receive(&body.encode(), &mut boxes), Reply::Stored);
        let messages = boxes.messages(b).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].sender(), a.address());
        assert_eq!(messages[0].body(), &body);
        assert_eq!(s.receive(&body.encode(), &mut boxes), Reply::Syntax);
        assert_eq!(
            s.receive(&Command::Quit.encode(), &mut boxes),
            Reply::Goodbye
        );
        assert_eq!(
            s.receive(&Command::Hello.encode(), &mut boxes),
            Reply::Closed
        );
        assert_eq!(boxes.messages(b).unwrap().len(), 1);
    }

    #[test]
    fn mailbox_and_message_quotas_do_not_discard_delivered_mail() {
        let (a, b, mut boxes, mut s) = lab();
        assert_eq!(boxes.add(a), Err(MailboxError::Duplicate));
        for n in 2..MAX_MAILBOXES {
            boxes
                .add(Alias::parse(&format!("pc-{n}@mail.example")).unwrap())
                .unwrap();
        }
        let extra = Alias::parse("pc-extra@mail.example").unwrap();
        assert_eq!(boxes.add(extra), Err(MailboxError::Limit));
        assert_eq!(s.receive(&Command::Hello.encode(), &mut boxes), Reply::Ok);
        let body = Body::parse("Lab message").unwrap().encode();
        for _ in 0..MAX_MESSAGES_PER_BOX {
            envelope(&mut s, &mut boxes, a, b);
            assert_eq!(s.receive(&body, &mut boxes), Reply::Stored);
        }
        let original = boxes.clone();
        envelope(&mut s, &mut boxes, a, b);
        assert_eq!(s.receive(&body, &mut boxes), Reply::InboxFull);
        assert_eq!(boxes, original);
        assert_eq!(
            s.receive(&Command::Data.encode(), &mut boxes),
            Reply::Sequence
        );
    }
}
