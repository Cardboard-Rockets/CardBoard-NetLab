//! POP3 sessions receive one bounded record per virtual TCP exchange.
use super::{Alias, Command, Reply, Session};
use crate::{
    Host,
    mail_transport::{ChannelError, Link, Responder, ServerMail, checked_link},
    tcp,
};
use netlab_topology::Project;
use std::{cell::RefCell, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(super::PORT).unwrap();
const GREETING_TRIGGER: &[u8] = b"NETLAB POP3 HELLO";
const GREETING: &[u8] = b"+OK mail.example NetLab POP3\r\n";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordReport {
    pub transport: tcp::Report,
    pub reply: Option<Reply>,
}

pub struct Channel<'a> {
    link: Link<'a>,
    store: &'a ServerMail,
    session: Session,
}

pub fn connect<'a>(
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
    selected_mailbox: Alias<'_>,
    store: &'a ServerMail,
) -> Result<(tcp::Report, Option<Channel<'a>>), ChannelError> {
    let link = checked_link(
        project,
        hosts,
        client,
        server,
        PORT,
        selected_mailbox,
        store,
    )?;
    let respond = |data: &[u8]| {
        if data == GREETING_TRIGGER {
            GREETING.to_vec()
        } else {
            Vec::new()
        }
    };
    let report = link.exchange(
        GREETING_TRIGGER,
        store
            .settings
            .pop3_enabled()
            .then_some(&respond as Responder<'_>),
    )?;
    let channel = match &report.outcome {
        tcp::Outcome::Received(bytes) if bytes == GREETING => Some(Channel {
            link,
            store,
            session: Session::new(selected_mailbox),
        }),
        tcp::Outcome::Received(_) => return Err(ChannelError::UnexpectedReply),
        tcp::Outcome::Refused | tcp::Outcome::Failed(_) => None,
    };
    Ok((report, channel))
}

impl Channel<'_> {
    pub fn command(&mut self, command: Command<'_>) -> Result<RecordReport, ChannelError> {
        let staged = RefCell::new(None);
        let respond = |data: &[u8]| {
            let mut session = self.session.clone();
            let reply = session.receive(data, &self.store.boxes);
            let wire = reply.encode();
            *staged.borrow_mut() = Some((session, reply));
            wire
        };
        let report = self.link.exchange(&command.encode(), Some(&respond))?;
        let reply = match &report.outcome {
            tcp::Outcome::Received(bytes) => {
                let (session, reply) = staged
                    .into_inner()
                    .filter(|(_, reply)| reply.encode() == *bytes)
                    .ok_or(ChannelError::UnexpectedReply)?;
                self.session = session;
                Some(reply)
            }
            tcp::Outcome::Refused | tcp::Outcome::Failed(_) => None,
        };
        Ok(RecordReport {
            transport: report,
            reply,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop, TcpFlags, mail_transport::tests::routed, smtp};
    use std::num::NonZeroU8;

    #[test]
    fn exact_smtp_data_is_retrieved_read_only_over_virtual_tcp110() {
        let (project, hosts, client) = routed(true, true, true);
        let before = project.clone();
        let mut store = ServerMail::from_project(&project, hosts[1].port.node).unwrap();
        let a = Alias::parse("a@mail.example").unwrap();
        let b = Alias::parse("b@mail.example").unwrap();
        let body = smtp::Body::parse("Routed lab mail\n.leading dot").unwrap();
        {
            let mut channel = smtp::connect(&project, &hosts, client, hosts[1], a, &mut store)
                .unwrap()
                .1
                .unwrap();
            for cmd in [
                smtp::Command::Hello,
                smtp::Command::Sender(a),
                smtp::Command::Recipient(b),
                smtp::Command::Data,
            ] {
                assert!(channel.command(cmd).unwrap().reply.is_some());
            }
            assert_eq!(
                channel.body(&body).unwrap().reply,
                Some(smtp::Reply::Stored)
            );
        }
        let stored = store.clone();
        let (greeting, channel) = connect(&project, &hosts, client, hosts[1], b, &store).unwrap();
        assert_eq!(greeting.outcome, tcp::Outcome::Received(GREETING.to_vec()));
        let mut channel = channel.unwrap();
        let id = NonZeroU8::new(1).unwrap();
        for (command, expected) in [
            (Command::Retrieve(id), Reply::Sequence),
            (Command::User(a), Reply::UserSelected),
            (Command::LabPass, Reply::Unavailable),
            (Command::User(b), Reply::UserSelected),
            (Command::LabPass, Reply::MailboxOpen),
        ] {
            assert_eq!(channel.command(command).unwrap().reply, Some(expected));
        }
        let report = channel.command(Command::Retrieve(id)).unwrap();
        let Some(Reply::Retrieved(message)) = report.reply else {
            panic!("no message")
        };
        assert_eq!(message.sender(), a.address());
        assert_eq!(message.body(), &body);
        let wire = Reply::Retrieved(message).encode();
        assert!(wire.ends_with(b"\r\n..leading dot\r\n.\r\n"));
        assert_eq!(
            report.transport.outcome,
            tcp::Outcome::Received(wire.clone())
        );
        assert!(report.transport.trace.iter().any(|entry| matches!(entry.action,
            Action::TcpAccepted { header, .. } if header.destination == PORT && header.flags == TcpFlags::Syn)));
        assert!(report.transport.trace.iter().any(|entry| matches!(entry.action,
            Action::TcpAccepted { header, bytes, .. } if header.source == PORT && bytes == wire.len())));
        assert_eq!(
            channel.command(Command::Quit).unwrap().reply,
            Some(Reply::Goodbye)
        );
        assert_eq!(project, before);
        assert_eq!(store, stored);
    }

    #[test]
    fn pop3_switch_and_reverse_route_are_independent() {
        let a = Alias::parse("a@mail.example").unwrap();
        for (enabled, route) in [(false, true), (true, false)] {
            let (project, hosts, client) = routed(true, enabled, route);
            let store = ServerMail::from_project(&project, hosts[1].port.node).unwrap();
            let (report, channel) = connect(&project, &hosts, client, hosts[1], a, &store).unwrap();
            assert!(channel.is_none());
            if !enabled {
                assert_eq!(report.outcome, tcp::Outcome::Refused);
            } else {
                assert!(matches!(report.outcome, tcp::Outcome::Failed(_)));
                assert!(report.trace.iter().any(|entry| matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::ReplyOffSubnet,
                        ..
                    }
                )));
            }
        }
        let (project, hosts, client) = routed(false, true, true);
        let mut store = ServerMail::from_project(&project, hosts[1].port.node).unwrap();
        assert!(
            connect(&project, &hosts, client, hosts[1], a, &store)
                .unwrap()
                .1
                .is_some()
        );
        assert_eq!(
            smtp::connect(&project, &hosts, client, hosts[1], a, &mut store)
                .unwrap()
                .0
                .outcome,
            tcp::Outcome::Refused
        );
    }
}
