//! FTP control travels through bounded TCP transactions in the simulated
//! topology. The lab session persists; the underlying stream is not reused.
use super::{CONTROL_PORT, Command, Reply, Session};
use crate::{Host, tcp};
use netlab_topology::{Profile, Project};
use std::{cell::RefCell, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(CONTROL_PORT).unwrap();
const GREETING_REQUEST: &[u8] = b"NETLAB FTP HELLO";
type Responder<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    Endpoints,
    Network(crate::Error),
    UnexpectedReply,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlReport {
    pub transport: tcp::Report,
    /// Absent when the simulated TCP transaction did not return data.
    pub reply: Option<Reply>,
}

#[derive(Clone, Copy)]
struct Link<'a> {
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
}

impl Link<'_> {
    fn control(
        self,
        data: &[u8],
        respond: Option<Responder<'_>>,
    ) -> Result<ControlReport, ChannelError> {
        let transport = tcp::exchange(
            self.project,
            self.hosts,
            respond.map(|respond| tcp::Listener {
                socket: tcp::Socket {
                    host: self.server.port,
                    port: PORT,
                },
                respond,
            }),
            tcp::Send {
                from: self.client,
                destination: self.server.address,
                port: PORT,
                data,
            },
        )
        .map_err(ChannelError::Network)?;
        let reply = match &transport.outcome {
            tcp::Outcome::Received(bytes) => {
                Some(Reply::decode(bytes).map_err(|_| ChannelError::UnexpectedReply)?)
            }
            tcp::Outcome::Refused | tcp::Outcome::Failed(_) => None,
        };
        Ok(ControlReport { transport, reply })
    }
}

/// One offline application session bound to the exact read-only project
/// snapshot and configured virtual endpoints.
pub struct ControlChannel<'a> {
    link: Link<'a>,
    session: Session,
}

fn matches_project_host(project: &Project, host: Host) -> bool {
    host.port.port == 0
        && project
            .host_ipv4(host.port.node, false)
            .is_some_and(|ip| ip.address() == host.address && ip.prefix() == host.prefix)
}

pub fn connect<'a>(
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
) -> Result<(ControlReport, Option<ControlChannel<'a>>), ChannelError> {
    if client.host.node == server.port.node
        || client.port == PORT
        || client.port == super::DATA_PORT
        || !hosts
            .iter()
            .any(|host| host.port == client.host && matches_project_host(project, *host))
        || !hosts.contains(&server)
        || !matches_project_host(project, server)
        || !project
            .node(server.port.node)
            .is_some_and(|node| node.profile == Profile::Server)
    {
        return Err(ChannelError::Endpoints);
    }
    let link = Link {
        project,
        hosts,
        client,
        server,
    };
    let session = project
        .ftp_config(server.port.node, false)
        .filter(|config| config.enabled)
        .map(|config| Session::new(config.allow_reader, config.allow_writer));
    let respond = |data: &[u8]| match &session {
        Some(session) if data == GREETING_REQUEST => session.greeting().encode(),
        _ => Reply::BadOrder.encode(),
    };
    let received = link.control(
        GREETING_REQUEST,
        session.as_ref().map(|_| &respond as Responder<'_>),
    )?;
    let channel = match (received.reply, session) {
        (Some(Reply::Ready), Some(session)) => Some(ControlChannel { link, session }),
        (None, _) => None,
        _ => return Err(ChannelError::UnexpectedReply),
    };
    Ok((received, channel))
}

impl ControlChannel<'_> {
    /// Apply a command to a staged state only after its virtual reply is
    /// actually delivered. Even 150 is only a preliminary reply.
    pub fn command(&mut self, command: Command<'_>) -> Result<ControlReport, ChannelError> {
        let request = command.encode();
        let staged = RefCell::new(None);
        let respond = |data: &[u8]| {
            let Ok(command) = Command::decode(data) else {
                return Reply::BadOrder.encode();
            };
            let mut session = self.session.clone();
            let reply = session.handle(command).reply();
            *staged.borrow_mut() = Some((session, reply));
            reply.encode()
        };
        let report = self.link.control(&request, Some(&respond))?;
        if let Some(reply) = report.reply {
            let (session, _) = staged
                .into_inner()
                .filter(|(_, expected)| *expected == reply)
                .ok_or(ChannelError::UnexpectedReply)?;
            self.session = session;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop, TcpFlags};
    use netlab_topology::{Applied, Command as Edit, Endpoint, HostIpv4, Position, ftp::Config};

    pub(super) fn routed(enabled: bool, gateway: bool) -> (Project, [Host; 2], tcp::Socket) {
        let mut project = Project::default();
        let mut add = |profile, name: &str, x| {
            let Applied::NodeAdded(node) = project
                .apply(Edit::Add {
                    profile,
                    name: name.into(),
                    position: Position { x, y: 180 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "Workstation", 145);
        let router = add(Profile::Router, "Transit", 390);
        let server = add(Profile::Server, "Files", 635);
        let outside = Endpoint { port: 1, ..router };
        let hosts = [
            (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
            (server, outside, [198, 51, 100, 30], [198, 51, 100, 1]),
        ]
        .map(|(port, hop, address, next_hop)| {
            let address = address.into();
            let next_hop = next_hop.into();
            project
                .apply(Edit::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address, 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(
                    port.node,
                    (port != server || gateway).then_some(next_hop),
                )
                .unwrap();
            project
                .set_running_interface_ipv4(hop, HostIpv4::new(next_hop, 24).ok())
                .unwrap();
            Host {
                port,
                address,
                prefix: 24,
            }
        });
        project
            .set_running_ftp_config(
                server.node,
                Some(Config {
                    enabled,
                    allow_reader: true,
                    allow_writer: false,
                    ..Config::default()
                }),
            )
            .unwrap();
        let client = tcp::Socket {
            host: pc,
            port: NonZeroU16::new(54_000).unwrap(),
        };
        (project, hosts, client)
    }

    fn assert_control(report: ControlReport, expected: Reply) {
        assert_eq!(report.reply, Some(expected));
        assert!(report.transport.trace.iter().any(|entry| matches!(
            entry.action,
            Action::TcpAccepted { header, .. } if header.flags == TcpFlags::Syn && header.destination == PORT
        )));
        assert!(report.transport.trace.iter().any(|entry| matches!(
            entry.action,
            Action::TcpAccepted { header, bytes, .. } if header.source == PORT && bytes > 0
        )));
    }

    #[test]
    fn routed_control_checks_lab_identity_over_tcp_without_editing_project() {
        let (project, hosts, client) = routed(true, true);
        let before = project.clone();
        let (greeting, channel) = connect(&project, &hosts, client, hosts[1]).unwrap();
        assert_control(greeting, Reply::Ready);
        let mut channel = channel.unwrap();
        for (command, reply) in [
            (b"USER writer\r\n".as_slice(), Reply::NeedPass),
            (b"PASS lab-write\r\n", Reply::NotAuthorized),
            (b"USER reader\r\n", Reply::NeedPass),
            (b"PASS lab-read\r\n", Reply::Authorized),
            (b"TYPE I\r\n", Reply::Binary),
            (b"EPSV\r\n", Reply::Passive(super::super::DATA_PORT)),
            (b"STOR lesson.bin\r\n", Reply::FileUnavailable),
            (b"EPSV\r\n", Reply::Passive(super::super::DATA_PORT)),
            (b"RETR lesson.bin\r\n", Reply::OpeningData),
            (b"QUIT\r\n", Reply::Goodbye),
        ] {
            assert_control(
                channel.command(Command::decode(command).unwrap()).unwrap(),
                reply,
            );
        }
        assert_eq!(project, before);
    }

    #[test]
    fn no_listener_and_no_return_path_are_distinct_and_never_open_a_session() {
        let (project, hosts, client) = routed(false, true);
        let (report, channel) = connect(&project, &hosts, client, hosts[1]).unwrap();
        assert_eq!(report.transport.outcome, tcp::Outcome::Refused);
        assert!(report.reply.is_none() && channel.is_none());
        let (project, hosts, client) = routed(true, false);
        let (report, channel) = connect(&project, &hosts, client, hosts[1]).unwrap();
        assert!(matches!(report.transport.outcome, tcp::Outcome::Failed(_)));
        assert!(report.transport.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::ReplyOffSubnet,
                ..
            }
        )));
        assert!(report.reply.is_none() && channel.is_none());
    }

    #[test]
    fn destination_must_match_static_address_of_the_project_server() {
        let (project, mut hosts, client) = routed(true, true);
        hosts[1].address = [203, 0, 113, 1].into();
        assert!(matches!(
            connect(&project, &hosts, client, hosts[1]),
            Err(ChannelError::Endpoints)
        ));
    }
}

mod data;
pub use data::{DataOperation, TransferOutcome, TransferReport};
