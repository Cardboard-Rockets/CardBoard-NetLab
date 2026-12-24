//! Shared offline mail endpoint validation and simulated TCP transport.
use crate::{
    Host,
    smtp::{Alias, Mailboxes},
    tcp,
};
use netlab_topology::{NodeId, Profile, Project, mail::Config};
use std::num::NonZeroU16;

pub(crate) type Responder<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    Endpoints,
    SettingsChanged,
    Origin,
    Network(crate::Error),
    UnexpectedReply,
}

/// Volatile and tied to one exact simulated server and configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerMail {
    server: NodeId,
    pub(crate) settings: Config,
    pub(crate) boxes: Mailboxes,
}

impl ServerMail {
    pub fn from_project(project: &Project, server: NodeId) -> Option<Self> {
        let settings = project.mail_config(server, false)?.clone();
        let mut boxes = Mailboxes::default();
        for alias in settings.aliases() {
            boxes.add(alias).ok()?;
        }
        Some(Self {
            server,
            settings,
            boxes,
        })
    }

    pub(crate) fn matches(&self, project: &Project, server: NodeId) -> bool {
        self.server == server && project.mail_config(server, false) == Some(&self.settings)
    }

    pub fn messages(&self, alias: Alias<'_>) -> Option<&[crate::smtp::Message]> {
        self.boxes.messages(alias)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Link<'a> {
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
    port: NonZeroU16,
}

impl Link<'_> {
    pub(crate) fn exchange(
        self,
        data: &[u8],
        reply: Option<Responder<'_>>,
    ) -> Result<tcp::Report, ChannelError> {
        tcp::exchange(
            self.project,
            self.hosts,
            reply.map(|respond| tcp::Listener {
                socket: tcp::Socket {
                    host: self.server.port,
                    port: self.port,
                },
                respond,
            }),
            tcp::Send {
                from: self.client,
                destination: self.server.address,
                port: self.port,
                data,
            },
        )
        .map_err(ChannelError::Network)
    }
}

fn matches_host(project: &Project, host: Host) -> bool {
    host.port.port == 0
        && project
            .host_ipv4(host.port.node, false)
            .is_some_and(|ip| ip.address() == host.address && ip.prefix() == host.prefix)
}

pub(crate) fn checked_link<'a>(
    project: &'a Project,
    hosts: &'a [Host],
    client: tcp::Socket,
    server: Host,
    port: NonZeroU16,
    origin: Alias<'_>,
    store: &ServerMail,
) -> Result<Link<'a>, ChannelError> {
    if client.host.node == server.port.node
        || client.port == port
        || !hosts
            .iter()
            .any(|host| host.port == client.host && matches_host(project, *host))
        || !hosts.contains(&server)
        || !matches_host(project, server)
        || !project
            .node(client.host.node)
            .is_some_and(|n| n.profile == Profile::Computer)
        || !project
            .node(server.port.node)
            .is_some_and(|n| n.profile == Profile::Server)
    {
        return Err(ChannelError::Endpoints);
    }
    if !store.matches(project, server.port.node) {
        return Err(ChannelError::SettingsChanged);
    }
    if store.boxes.messages(origin).is_none() {
        return Err(ChannelError::Origin);
    }
    Ok(Link {
        project,
        hosts,
        client,
        server,
        port,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use netlab_topology::{Applied, Command as Edit, Endpoint, HostIpv4, Position};

    pub(crate) fn routed(
        smtp: bool,
        pop3: bool,
        gateway: bool,
    ) -> (Project, [Host; 2], tcp::Socket) {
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
        let server = add(Profile::Server, "Mail lab", 635);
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
            .set_running_mail_config(
                server.node,
                Config::new(smtp, pop3, ["a@mail.example", "b@mail.example"]),
            )
            .unwrap();
        let client = tcp::Socket {
            host: pc,
            port: NonZeroU16::new(54_000).unwrap(),
        };
        (project, hosts, client)
    }
}
