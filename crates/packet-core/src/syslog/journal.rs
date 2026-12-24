use std::collections::VecDeque;

use netlab_topology::NodeId;

use super::{Delivery, Event, Outcome};

pub const MAX_ROWS_PER_SERVER: usize = 64;
pub const MAX_JOURNAL_ROWS: usize = 256;

/// One transient journal for a workspace. Start a new instance when opening
/// another project even if its devices have the same IDs. No project/archive
/// trait or host I/O is implemented.
#[derive(Debug, Default)]
pub struct Journal {
    history: VecDeque<(NodeId, Event)>,
}

impl Journal {
    /// Record accepted traffic once when its simulation completes. The
    /// receiving Server comes from that delivery, not a UI-supplied key.
    /// Filtered or dropped events do not allocate journal rows.
    pub fn observe(&mut self, delivery: Delivery) -> bool {
        let collector = delivery.collector();
        let Outcome::Accepted(row) = delivery.outcome else {
            return false;
        };
        let matching = || {
            self.history
                .iter()
                .enumerate()
                .filter(|(_, (server, _))| *server == collector)
        };
        if matching().count() == MAX_ROWS_PER_SERVER {
            let oldest = matching().next().expect("server has rows").0;
            self.history.remove(oldest);
        }
        if self.history.len() == MAX_JOURNAL_ROWS {
            self.history.pop_front();
        }
        self.history.push_back((collector, row));
        true
    }

    /// Rows are oldest to newest; iterate in reverse for a latest-first UI.
    pub fn rows(&self, collector: NodeId) -> impl DoubleEndedIterator<Item = &Event> + '_ {
        self.history
            .iter()
            .filter_map(move |(server, row)| (*server == collector).then_some(row))
    }

    pub fn clear(&mut self, collector: NodeId) -> bool {
        let previous = self.history.len();
        self.history.retain(|(server, _)| *server != collector);
        previous != self.history.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syslog::{Message, send};
    use netlab_topology::{
        Applied, Command, Endpoint, HostIpv4, Position, Profile, Project, syslog::Config,
    };

    fn lab(count: usize) -> (Project, NodeId, Vec<NodeId>) {
        let mut project = Project::default();
        let mut add = |profile, name: String| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name,
                    position: Position { x: 100, y: 180 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            node
        };
        let client = add(Profile::Computer, "PC".into());
        let bridge = add(Profile::Switch, "Switch".into());
        let servers: Vec<_> = (0..count)
            .map(|i| add(Profile::Server, format!("Collector-{i}")))
            .collect();
        for (port, node) in std::iter::once(client)
            .chain(servers.iter().copied())
            .enumerate()
        {
            project
                .apply(Command::Connect {
                    a: Endpoint { node, port: 0 },
                    b: Endpoint {
                        node: bridge,
                        port: port as u16,
                    },
                    cable: None,
                })
                .unwrap();
            let addr = [192, 0, 2, 20 + port as u8].into();
            project
                .set_running_host_ipv4(node, HostIpv4::new(addr, 24).ok())
                .unwrap();
            if node != client {
                project
                    .set_running_syslog_config(node, Config::new(true, 4))
                    .unwrap();
            }
        }
        (project, client, servers)
    }

    fn emit(
        project: &Project,
        client: NodeId,
        server: NodeId,
        seq: usize,
        severity: u8,
    ) -> Delivery {
        send(
            project,
            client,
            server,
            Message {
                facility: 16,
                severity,
                host: "PC",
                app: "NetLab",
                id: "LAB",
                text: &seq.to_string(),
            },
        )
        .unwrap()
    }

    #[test]
    fn stays_in_memory_and_ignores_dropped_and_filtered_events() {
        let (mut project, client, servers) = lab(2);
        let mut journal = Journal::default();
        let [first, second] = [servers[0], servers[1]];
        let baseline = project.clone();
        assert!(journal.observe(emit(&project, client, first, 1, 4)));
        assert!(journal.observe(emit(&project, client, second, 2, 3)));
        assert!(!journal.observe(emit(&project, client, first, 3, 5)));
        assert_eq!(project, baseline);
        project.set_running_syslog_config(first, None).unwrap();
        assert!(!journal.observe(emit(&project, client, first, 4, 0)));
        assert_eq!(journal.rows(first).next().unwrap().text, "1");
        assert_eq!(journal.rows(first).count(), 1);
        assert!(journal.clear(first));
        assert!(!journal.clear(first));
        assert_eq!(journal.rows(second).next().unwrap().text, "2");
        assert_eq!(Journal::default().rows(second).count(), 0);
    }

    #[test]
    fn caps_each_server_without_evicting_unrelated_rows_below_global_limit() {
        let (project, client, servers) = lab(2);
        let mut journal = Journal::default();
        let [busy, quiet] = [servers[0], servers[1]];
        assert!(journal.observe(emit(&project, client, quiet, 900, 0)));
        for i in 0..MAX_ROWS_PER_SERVER + 3 {
            assert!(journal.observe(emit(&project, client, busy, i, 4)));
        }
        let rows: Vec<_> = journal
            .rows(busy)
            .map(|row| row.text.parse::<usize>().unwrap())
            .collect();
        assert_eq!(rows, (3..MAX_ROWS_PER_SERVER + 3).collect::<Vec<_>>());
        assert_eq!(journal.rows(quiet).next().unwrap().text, "900");
    }

    #[test]
    fn total_cap_evicts_global_oldest_when_every_collector_is_below_its_cap() {
        let (project, client, servers) = lab(5);
        let mut journal = Journal::default();
        for i in 0..MAX_JOURNAL_ROWS + 1 {
            let server = servers[i % servers.len()];
            assert!(journal.observe(emit(&project, client, server, i, 4)));
        }
        assert_eq!(journal.history.len(), MAX_JOURNAL_ROWS);
        assert_eq!(journal.rows(servers[0]).next().unwrap().text, "5");
        assert_eq!(journal.rows(servers[1]).next().unwrap().text, "1");
        assert_eq!(journal.rows(servers[1]).next_back().unwrap().text, "256");
    }
}
