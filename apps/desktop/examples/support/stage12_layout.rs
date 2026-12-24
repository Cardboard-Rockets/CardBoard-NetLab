use netlab_topology::{Applied, Command, Endpoint, Position, Profile, Project};

pub fn linear_routers() -> (Project, Endpoint, Endpoint, [Endpoint; 3]) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 0 },
            })
            .unwrap()
        else {
            unreachable!("add returns a node")
        };
        Endpoint { node, port: 0 }
    };
    let a = add(Profile::Computer, "PC-A", -320);
    let r0 = add(Profile::Router, "R0", -160);
    let r1 = add(Profile::Router, "R1", 0);
    let r2 = add(Profile::Router, "R2", 160);
    let b = add(Profile::Computer, "PC-B", 320);
    let other = |at| Endpoint { port: 1, ..at };
    for (a, b) in [(a, r0), (other(r0), r1), (other(r1), r2), (other(r2), b)] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    (project, a, b, [r0, r1, r2])
}
