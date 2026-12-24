//! Each record crosses a bounded TCP exchange in the simulated topology.
//! The application state is continuous; individual TCP streams are not reused.
use super::{Alias, Body, Command, Reply, Session};
pub use crate::mail_transport::{ChannelError, ServerMail};
use crate::mail_transport::{Link, Responder, checked_link};
use crate::{Host, tcp};
use netlab_topology::Project;
use std::{cell::RefCell, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(super::PORT).unwrap();
const GREETING_TRIGGER: &[u8] = b"NETLAB SMTP HELLO";
const GREETING: &[u8] = b"220 mail.example NetLab SMTP\r\n";

const REPLIES: [(Reply, &[u8]); 10] = [
    (Reply::Ok, b"250 OK\r\n"),
    (Reply::StartData, b"354 Enter lab message\r\n"),
    (Reply::Stored, b"250 Lab message stored\r\n"),
    (Reply::Goodbye, b"221 Closing\r\n"),
    (Reply::Syntax, b"500 Invalid record\r\n"),
    (Reply::Sequence, b"503 Bad sequence\r\n"),
    (Reply::UnknownMailbox, b"550 Unknown mailbox\r\n"),
    (Reply::InboxFull, b"452 Mailbox full\r\n"),
    (Reply::InvalidBody, b"554 Invalid lab message\r\n"),
    (Reply::Closed, b"421 Session closed\r\n"),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordReport {
    pub transport: tcp::Report,
    pub reply: Option<Reply>,
}

pub struct Channel<'a> {
    link: Link<'a>,
    store: &'a mut ServerMail,
    session: Session,
}

pub fn connect<'a>(
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
    origin: Alias<'_>,
    store: &'a mut ServerMail,
) -> Result<(tcp::Report, Option<Channel<'a>>), ChannelError> {
    let link = checked_link(project, hosts, client, server, PORT, origin, store)?;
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
            .smtp_enabled()
            .then_some(&respond as Responder<'_>),
    )?;
    let channel = match &report.outcome {
        tcp::Outcome::Received(bytes) if bytes == GREETING => Some(Channel {
            link,
            store,
            session: Session::new(origin),
        }),
        tcp::Outcome::Received(_) => return Err(ChannelError::UnexpectedReply),
        tcp::Outcome::Refused | tcp::Outcome::Failed(_) => None,
    };
    Ok((report, channel))
}

impl Channel<'_> {
    pub fn command(&mut self, command: Command<'_>) -> Result<RecordReport, ChannelError> {
        self.record(&command.encode())
    }

    pub fn body(&mut self, body: &Body) -> Result<RecordReport, ChannelError> {
        self.record(&body.encode())
    }

    fn record(&mut self, bytes: &[u8]) -> Result<RecordReport, ChannelError> {
        let staged = RefCell::new(None);
        let respond = |received: &[u8]| {
            let mut session = self.session.clone();
            let mut boxes = self.store.boxes.clone();
            let result = session.receive(received, &mut boxes);
            *staged.borrow_mut() = Some((session, boxes, result));
            REPLIES
                .iter()
                .find(|(reply, _)| *reply == result)
                .expect("all replies have wire status")
                .1
                .to_vec()
        };
        let report = self.link.exchange(bytes, Some(&respond))?;
        let reply = match &report.outcome {
            tcp::Outcome::Received(response) => {
                let (session, boxes, expected) =
                    staged.into_inner().ok_or(ChannelError::UnexpectedReply)?;
                let verified = REPLIES
                    .iter()
                    .find(|(_, wire)| *wire == response)
                    .map(|(reply, _)| *reply)
                    .filter(|reply| *reply == expected)
                    .ok_or(ChannelError::UnexpectedReply)?;
                self.session = session;
                self.store.boxes = boxes;
                Some(verified)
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
    use crate::mail_transport::tests::routed;
    use crate::{Action, Drop, TcpFlags};
    use netlab_topology::mail::Config;
    fn alias(address: &str) -> Alias<'_> {
        Alias::parse(address).unwrap()
    }

    #[test]
    fn routed_commands_and_body_cross_tcp_and_reach_only_local_mailbox() {
        let (project, hosts, client) = routed(true, true, true);
        let snapshot = project.clone();
        let a = alias("a@mail.example");
        let b = alias("b@mail.example");
        let unknown = alias("nobody@mail.example");
        let mut store = ServerMail::from_project(&project, hosts[1].port.node).unwrap();
        let (greeting, channel) =
            connect(&project, &hosts, client, hosts[1], a, &mut store).unwrap();
        assert_eq!(greeting.outcome, tcp::Outcome::Received(GREETING.to_vec()));
        let mut channel = channel.unwrap();
        for (command, expected) in [
            (Command::Hello, Reply::Ok),
            (Command::Sender(a), Reply::Ok),
            (Command::Recipient(unknown), Reply::UnknownMailbox),
            (Command::Recipient(b), Reply::Ok),
            (Command::Data, Reply::StartData),
        ] {
            let report = channel.command(command).unwrap();
            assert_eq!(report.reply, Some(expected));
            assert!(report.transport.trace.iter().any(|entry| matches!(
                entry.action,
                Action::TcpAccepted { header, .. } if header.destination == PORT && header.flags == TcpFlags::Syn
            )));
        }
        let body = Body::parse("Routed lab mail\n.leading dot").unwrap();
        let report = channel.body(&body).unwrap();
        assert_eq!(report.reply, Some(Reply::Stored));
        assert!(report.transport.trace.iter().any(|entry| matches!(
            entry.action,
            Action::TcpAccepted { header, bytes, .. } if header.destination == PORT && bytes == body.encode().len()
        )));
        assert_eq!(
            channel.command(Command::Quit).unwrap().reply,
            Some(Reply::Goodbye)
        );
        assert!(store.messages(a).unwrap().is_empty());
        assert_eq!(store.messages(b).unwrap()[0].body(), &body);
        assert!(store.messages(unknown).is_none());
        assert_eq!(project, snapshot);
        assert!(
            ServerMail::from_project(&project, hosts[1].port.node)
                .unwrap()
                .messages(b)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn service_off_and_no_return_path_never_publish_mail() {
        for (enabled, gateway) in [(false, true), (true, false)] {
            let (project, hosts, client) = routed(enabled, true, gateway);
            let a = alias("a@mail.example");
            let mut store = ServerMail::from_project(&project, hosts[1].port.node).unwrap();
            let (report, channel) =
                connect(&project, &hosts, client, hosts[1], a, &mut store).unwrap();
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
            assert!(store.messages(a).unwrap().is_empty());
        }
    }

    #[test]
    fn connects_only_to_exact_configuration_and_bound_origin() {
        let (mut project, mut hosts, client) = routed(true, true, true);
        let a = alias("a@mail.example");
        let unknown = alias("missing@mail.example");
        let server = hosts[1];
        let mut store = ServerMail::from_project(&project, server.port.node).unwrap();
        assert!(matches!(
            connect(&project, &hosts, client, server, unknown, &mut store),
            Err(ChannelError::Origin)
        ));
        hosts[1].address = [203, 0, 113, 1].into();
        assert!(matches!(
            connect(&project, &hosts, client, hosts[1], a, &mut store),
            Err(ChannelError::Endpoints)
        ));
        hosts[1] = server;
        project
            .set_running_mail_config(
                server.port.node,
                Config::new(false, true, ["a@mail.example"]),
            )
            .unwrap();
        assert!(matches!(
            connect(&project, &hosts, client, server, a, &mut store),
            Err(ChannelError::SettingsChanged)
        ));
    }
}
