//! Workspace-local offline mail operations. Workers get immutable project
//! snapshots and may only propose a new in-memory inbox after SMTP delivery.
use crate::{
    Drop, Host, pop3,
    smtp::{self, Alias, Body, Message, ServerMail},
    tcp,
};
use netlab_topology::{Endpoint, NodeId, Project};
use std::{
    collections::BTreeMap,
    num::{NonZeroU8, NonZeroU16},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_DEVICES: usize = 64;
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(54_100).unwrap();
static NEXT_RUNTIME: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Devices,
    Configuration,
    Endpoints,
    Alias,
    Stale,
    NoListener,
    Network(Drop),
    Simulation,
    Smtp(smtp::Reply),
    Pop3,
}

pub enum Action {
    Send { recipient: String, body: Body },
    List,
    Read(NonZeroU8),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Output {
    Sent,
    Inbox(Vec<pop3::Item>),
    Message(Message),
}

struct Slot {
    generation: u64,
    store: ServerMail,
}

/// Each desktop workspace owns one runtime. No persistence or global mailboxes.
pub struct Runtime {
    epoch: u64,
    next_generation: u64,
    slots: BTreeMap<NodeId, Slot>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            epoch: NEXT_RUNTIME.fetch_add(1, Ordering::Relaxed),
            next_generation: 0,
            slots: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    epoch: u64,
    revision: u64,
    generation: u64,
    server: NodeId,
}

pub struct Job {
    project: Project,
    store: ServerMail,
    stamp: Stamp,
    client: NodeId,
    address: String,
}

pub struct Completed {
    stamp: Stamp,
    store: Option<ServerMail>,
    output: Output,
}

impl Runtime {
    fn generation(&mut self) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1);
        self.next_generation
    }

    /// Keep inboxes through unrelated changes, but clear an inbox if its
    /// configuration is replaced or its server no longer exists.
    pub fn reconcile(&mut self, project: &Project) {
        self.slots
            .retain(|server, slot| slot.store.matches(project, *server));
    }

    pub fn start(
        &mut self,
        project: &Project,
        revision: u64,
        client: NodeId,
        server: NodeId,
        address: Alias<'_>,
    ) -> Result<Job, Problem> {
        if project.nodes().take(MAX_DEVICES + 1).count() > MAX_DEVICES {
            return Err(Problem::Devices);
        }
        let config = project
            .mail_config(server, false)
            .ok_or(Problem::Configuration)?;
        if !config.aliases().any(|a| a == address) {
            return Err(Problem::Alias);
        }
        self.reconcile(project);
        if !self.slots.contains_key(&server) {
            let store = ServerMail::from_project(project, server).ok_or(Problem::Configuration)?;
            let generation = self.generation();
            self.slots.insert(server, Slot { generation, store });
        }
        let slot = &self.slots[&server];
        Ok(Job {
            project: project.clone(),
            store: slot.store.clone(),
            stamp: Stamp {
                epoch: self.epoch,
                revision,
                generation: slot.generation,
                server,
            },
            client,
            address: address.address(),
        })
    }

    /// Accept only the current workspace revision and server generation.
    /// A concurrent delivery invalidates any older read or proposed write.
    pub fn finish(
        &mut self,
        project: &Project,
        revision: u64,
        completed: Completed,
    ) -> Result<Output, Problem> {
        self.reconcile(project);
        let stamp = completed.stamp;
        if stamp.epoch != self.epoch
            || stamp.revision != revision
            || !self
                .slots
                .get(&stamp.server)
                .is_some_and(|s| s.generation == stamp.generation)
        {
            return Err(Problem::Stale);
        }
        if let Some(store) = completed.store {
            let generation = self.generation();
            self.slots.insert(stamp.server, Slot { generation, store });
        }
        Ok(completed.output)
    }
}

fn host(project: &Project, node: NodeId) -> Option<Host> {
    let ipv4 = project.host_ipv4(node, false)?;
    Some(Host {
        port: Endpoint { node, port: 0 },
        address: ipv4.address(),
        prefix: ipv4.prefix(),
    })
}

fn failure(report: tcp::Report) -> Problem {
    match report.outcome {
        tcp::Outcome::Refused => Problem::NoListener,
        tcp::Outcome::Failed(drop) => Problem::Network(drop),
        tcp::Outcome::Received(_) => Problem::Simulation,
    }
}

fn channel(why: smtp::ChannelError) -> Problem {
    match why {
        smtp::ChannelError::Endpoints => Problem::Endpoints,
        smtp::ChannelError::SettingsChanged => Problem::Stale,
        smtp::ChannelError::Origin => Problem::Alias,
        _ => Problem::Simulation,
    }
}

impl Job {
    pub fn run(mut self, action: Action) -> Result<Completed, Problem> {
        let project = &self.project;
        let client = host(project, self.client).ok_or(Problem::Endpoints)?;
        let server = host(project, self.stamp.server).ok_or(Problem::Endpoints)?;
        let hosts: Vec<_> = project
            .nodes()
            .filter_map(|(id, _)| host(project, id))
            .collect();
        let socket = tcp::Socket {
            host: client.port,
            port: CLIENT_PORT,
        };
        let address = Alias::parse(&self.address).ok_or(Problem::Alias)?;
        let (output, store) = match action {
            Action::Send { recipient, body } => {
                let recipient = Alias::parse(&recipient).ok_or(Problem::Alias)?;
                let (greeting, session) =
                    smtp::connect(project, &hosts, socket, server, address, &mut self.store)
                        .map_err(channel)?;
                let mut session = session.ok_or_else(|| failure(greeting))?;
                for (command, expected) in [
                    (smtp::Command::Hello, smtp::Reply::Ok),
                    (smtp::Command::Sender(address), smtp::Reply::Ok),
                    (smtp::Command::Recipient(recipient), smtp::Reply::Ok),
                    (smtp::Command::Data, smtp::Reply::StartData),
                ] {
                    let report = session.command(command).map_err(channel)?;
                    let actual = report.reply.ok_or_else(|| failure(report.transport))?;
                    if actual != expected {
                        return Err(Problem::Smtp(actual));
                    }
                }
                let report = session.body(&body).map_err(channel)?;
                let actual = report.reply.ok_or_else(|| failure(report.transport))?;
                if actual != smtp::Reply::Stored {
                    return Err(Problem::Smtp(actual));
                }
                (Output::Sent, Some(self.store))
            }
            Action::List | Action::Read(_) => {
                let (greeting, session) =
                    pop3::connect(project, &hosts, socket, server, address, &self.store)
                        .map_err(channel)?;
                let mut session = session.ok_or_else(|| failure(greeting))?;
                for (command, expected) in [
                    (pop3::Command::User(address), pop3::Reply::UserSelected),
                    (pop3::Command::LabPass, pop3::Reply::MailboxOpen),
                ] {
                    let report = session.command(command).map_err(channel)?;
                    let actual = report.reply.ok_or_else(|| failure(report.transport))?;
                    if actual != expected {
                        return Err(Problem::Pop3);
                    }
                }
                let command = match action {
                    Action::Read(id) => pop3::Command::Retrieve(id),
                    _ => pop3::Command::List(None),
                };
                let report = session.command(command).map_err(channel)?;
                let actual = report.reply.ok_or_else(|| failure(report.transport))?;
                let output = match actual {
                    pop3::Reply::Items(rows) => Output::Inbox(rows),
                    pop3::Reply::Retrieved(message) => Output::Message(message),
                    _ => return Err(Problem::Pop3),
                };
                (output, None)
            }
        };
        Ok(Completed {
            stamp: self.stamp,
            store,
            output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_transport::tests::routed;
    use netlab_topology::mail::Config;

    fn start(
        runtime: &mut Runtime,
        project: &Project,
        client: NodeId,
        server: NodeId,
        addr: &str,
    ) -> Job {
        runtime
            .start(project, 1, client, server, Alias::parse(addr).unwrap())
            .unwrap()
    }

    fn send(text: &str) -> Action {
        Action::Send {
            recipient: "b@mail.example".into(),
            body: Body::parse(text).unwrap(),
        }
    }

    #[test]
    fn concurrent_result_and_cold_workspace_cannot_replace_mail() {
        let (project, hosts, _) = routed(true, true, true);
        let before = project.clone();
        let (pc, server) = (hosts[0].port.node, hosts[1].port.node);
        let mut runtime = Runtime::default();
        let first = start(&mut runtime, &project, pc, server, "a@mail.example")
            .run(send("First"))
            .unwrap();
        let second = start(&mut runtime, &project, pc, server, "a@mail.example")
            .run(send("Second"))
            .unwrap();
        assert_eq!(runtime.finish(&project, 1, first), Ok(Output::Sent));
        assert_eq!(runtime.finish(&project, 1, second), Err(Problem::Stale));
        let read = start(&mut runtime, &project, pc, server, "b@mail.example")
            .run(Action::Read(NonZeroU8::MIN))
            .unwrap();
        let Output::Message(message) = runtime.finish(&project, 1, read).unwrap() else {
            panic!("no message")
        };
        assert_eq!(message.body().as_str(), "First");
        let pending = start(&mut runtime, &project, pc, server, "a@mail.example")
            .run(send("Other workspace"))
            .unwrap();
        let mut cold = Runtime::default();
        assert_eq!(cold.finish(&project, 1, pending), Err(Problem::Stale));
        let cold_list = start(&mut cold, &project, pc, server, "b@mail.example")
            .run(Action::List)
            .unwrap();
        assert_eq!(
            cold.finish(&project, 1, cold_list),
            Ok(Output::Inbox(vec![]))
        );
        assert_eq!(project, before);
    }

    #[test]
    fn unrelated_revision_retains_mail_but_replacing_server_settings_clears_it() {
        let (mut project, hosts, _) = routed(true, true, true);
        let (pc, server) = (hosts[0].port.node, hosts[1].port.node);
        let mut runtime = Runtime::default();
        let ready = start(&mut runtime, &project, pc, server, "a@mail.example")
            .run(send("Keep me"))
            .unwrap();
        assert_eq!(runtime.finish(&project, 1, ready), Ok(Output::Sent));
        let stale = start(&mut runtime, &project, pc, server, "a@mail.example")
            .run(send("Stale"))
            .unwrap();
        assert_eq!(runtime.finish(&project, 2, stale), Err(Problem::Stale));
        let list = start(&mut runtime, &project, pc, server, "b@mail.example")
            .run(Action::List)
            .unwrap();
        assert!(
            matches!(runtime.finish(&project, 1, list), Ok(Output::Inbox(ref items)) if items.len() == 1)
        );
        project
            .set_running_mail_config(
                server,
                Config::new(false, true, ["a@mail.example", "b@mail.example"]),
            )
            .unwrap();
        runtime.reconcile(&project);
        let list = start(&mut runtime, &project, pc, server, "b@mail.example")
            .run(Action::List)
            .unwrap();
        assert_eq!(runtime.finish(&project, 1, list), Ok(Output::Inbox(vec![])));
        let refused =
            start(&mut runtime, &project, pc, server, "a@mail.example").run(send("No listener"));
        assert!(matches!(refused, Err(Problem::NoListener)));
    }
}
