use super::*;
use netlab_topology::{LinkId, NodeId};
use std::time::Instant;

fn segmented_fixture(count: usize) -> (Project, LinkId) {
    fn add(topology: &mut Topology, index: usize, profile: Profile) -> NodeId {
        let grid = i32::try_from(index).unwrap();
        let Applied::NodeAdded(id) = topology
            .apply(Command::Add {
                profile,
                name: format!("Node {index:04}"),
                position: Position {
                    x: (grid % 40) * 112 - 2240,
                    y: (grid / 40) * 76 - 950,
                },
            })
            .unwrap()
        else {
            panic!("expected a new device");
        };
        id
    }

    let mut topology = Topology::default();
    let mut first_link = None;
    for start in (0..count).step_by(8) {
        let switch = add(&mut topology, start, Profile::Switch);
        for offset in 1..8.min(count - start) {
            let client = add(
                &mut topology,
                start + offset,
                if offset == 1 {
                    Profile::Server
                } else {
                    Profile::Computer
                },
            );
            let Applied::LinkAdded(id) = topology
                .apply(Command::Connect {
                    a: Endpoint {
                        node: client,
                        port: 0,
                    },
                    b: Endpoint {
                        node: switch,
                        port: u16::try_from(offset - 1).unwrap(),
                    },
                    cable: None,
                })
                .unwrap()
            else {
                panic!("expected a new cable");
            };
            first_link.get_or_insert(id);
        }
    }
    assert_eq!(topology.nodes().count(), count);
    assert_eq!(topology.links().count(), count - count.div_ceil(8));
    (Project::from_topology(topology), first_link.unwrap())
}

#[test]
fn segmented_projects_round_trip_after_cable_edit_and_failed_replace() {
    for count in [100, 1_000] {
        let started = Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("segmented.cnl");
        let truncated = dir.path().join("truncated.cnl");
        let (original, link) = segmented_fixture(count);
        save(&good, &original).unwrap();
        let mut edited = open(&good).unwrap().project;
        assert_eq!(original, edited);
        let before = std::fs::read(&good).unwrap();
        for boundary in [0, 1, before.len() / 2, before.len() - 24] {
            std::fs::write(&truncated, &before[..boundary]).unwrap();
            assert!(
                open(&truncated).is_err(),
                "accepted {boundary} of {} bytes",
                before.len()
            );
        }

        edited.apply(Command::Disconnect(link)).unwrap();
        assert_ne!(original, edited);
        let injected = save_using(&good, &edited, |staged, _| {
            assert_eq!(open(staged.path()).unwrap().project, edited);
            Err(std::io::Error::other("injected replacement failure"))
        });
        assert!(matches!(injected, Err(Error::Io(_))));
        assert_eq!(std::fs::read(&good).unwrap(), before);
        assert_eq!(open(&good).unwrap().project, original);
        save(&good, &edited).unwrap();

        // Separate file handles and newly reconstructed models, not repeated use of
        // a cached project; no claim about operating-system disk cache.
        for _ in 0..25 {
            assert_eq!(open(&good).unwrap().project, edited);
        }
        assert_eq!(dir.path().read_dir().unwrap().count(), 2);
        eprintln!(
            "{count} devices, {} initial bytes, 25 reopen cycles, 4 truncations and replacement failure: {:?}",
            before.len(),
            started.elapsed()
        );
    }
}
