//! Instructor-facing service choices must not reveal completely disconnected LANs.
//! This is an upper bound on physical reachability, not device discovery or a
//! substitute for routing, VLAN, ARP, TCP/UDP or ACL admission in packet-core.
use crate::Workspace;
use netlab_topology::{EquipmentModel, LinkState, Medium, NodeId, Profile, Project};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

impl Workspace {
    pub(crate) fn service_component(&self, source: NodeId) -> BTreeSet<NodeId> {
        connected(
            &self.topology,
            source,
            self.topology.nodes().filter_map(|(id, _)| {
                self.wireless
                    .access_point(&self.topology, id)
                    .map(|ap| (id, ap))
            }),
        )
    }
}

fn connected(
    project: &Project,
    source: NodeId,
    radio_links: impl IntoIterator<Item = (NodeId, NodeId)>,
) -> BTreeSet<NodeId> {
    let mut result = BTreeSet::new();
    if project.powered(source) != Some(true) {
        return result;
    }
    let mut links = BTreeMap::<NodeId, Vec<NodeId>>::new();
    let mut attach = |a, b| {
        links.entry(a).or_default().push(b);
        links.entry(b).or_default().push(a);
    };
    for (_, link) in project.links() {
        let [a, b] = link.ends;
        if link.medium != Medium::Console
            && project.connected_state(link, a) == Some(LinkState::Up)
            && project.connected_state(link, b) == Some(LinkState::Up)
        {
            attach(a.node, b.node);
        }
    }
    for (client, ap) in radio_links {
        if project.powered(client) == Some(true) && project.powered(ap) == Some(true) {
            attach(client, ap);
        }
    }
    let mut queue = VecDeque::from([source]);
    while let Some(node) = queue.pop_front() {
        if !result.insert(node) {
            continue;
        }
        let transit = node == source
            || project.node(node).is_some_and(|device| {
                !matches!(device.profile, Profile::Computer | Profile::Server)
                    || device.model == Some(EquipmentModel::IpPhone)
            });
        if transit && let Some(neighbors) = links.get(&node) {
            queue.extend(neighbors.iter().copied());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Endpoint, Position};

    #[test]
    fn only_physically_connected_powered_data_peers_are_candidates() {
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected node");
            };
            id
        };
        let pc = add(Profile::Computer, "PC");
        let sw = add(Profile::Switch, "SW");
        let online = add(Profile::Server, "Online");
        let isolated = add(Profile::Server, "Isolated");
        for (one, two, port) in [(pc, sw, 0), (online, sw, 1)] {
            project
                .apply(Command::Connect {
                    a: Endpoint { node: one, port: 0 },
                    b: Endpoint { node: two, port },
                    cable: None,
                })
                .unwrap();
        }
        let current = connected(&project, pc, []);
        assert!(current.contains(&online));
        assert!(!current.contains(&isolated));
        assert!(!connected(&project, isolated, []).contains(&pc));
        let radio = connected(&project, pc, [(pc, isolated)]);
        assert!(radio.contains(&isolated));
        project
            .set_running_port(Endpoint { node: sw, port: 1 }, false)
            .unwrap();
        assert!(!connected(&project, pc, []).contains(&online));
    }
}
