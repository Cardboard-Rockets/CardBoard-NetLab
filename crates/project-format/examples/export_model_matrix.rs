//! Synthetic model compatibility fixtures. No Cisco project inputs.
use netlab_topology::{
    Applied, Command, CustomLayout, Endpoint, EquipmentModel, HostIpv4, Medium, NodeId, Position,
    Profile, Project,
    routing::{Network, Static, Table},
};
use std::{net::Ipv4Addr, path::Path};
fn add(
    p: &mut Project,
    name: &str,
    profile: Profile,
    model: Option<EquipmentModel>,
    custom: Option<CustomLayout>,
    x: i32,
    y: i32,
) -> NodeId {
    let position = Position { x, y };
    let name = name.into();
    let cmd = if let Some(model) = model {
        Command::AddModel {
            model,
            name,
            position,
        }
    } else if let Some(layout) = custom {
        Command::AddCustom {
            profile,
            layout,
            name,
            position,
        }
    } else {
        Command::Add {
            profile,
            name,
            position,
        }
    };
    match p.apply(cmd).expect("synthetic add") {
        Applied::NodeAdded(id) => id,
        _ => panic!("expected node"),
    }
}
fn connect(p: &mut Project, a: NodeId, ap: u16, b: NodeId, bp: u16) {
    p.apply(Command::Connect {
        a: Endpoint { node: a, port: ap },
        b: Endpoint { node: b, port: bp },
        cable: Some(Medium::Copper),
    })
    .expect("synthetic connect");
}
fn addr(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}
fn ip(p: &mut Project, n: NodeId, port: u16, address: &str) {
    p.set_running_interface_ipv4(
        Endpoint { node: n, port },
        Some(HostIpv4::new(addr(address), 24).unwrap()),
    )
    .unwrap();
}
fn host(p: &mut Project, n: NodeId, address: &str, gateway: Option<&str>) {
    p.set_running_host_ipv4(n, Some(HostIpv4::new(addr(address), 24).unwrap()))
        .unwrap();
    if let Some(s) = gateway {
        p.set_running_host_gateway(n, Some(addr(s))).unwrap();
    }
}
fn routes(p: &mut Project, n: NodeId, values: &[(&str, &str)]) {
    let mut t = Table::default();
    for &(net, gateway) in values {
        t.put(Static {
            destination: Network::new(addr(net), 24).unwrap(),
            next_hop: addr(gateway),
        })
        .unwrap();
    }
    p.set_running_static_routes(n, t).unwrap();
}
fn routers() -> Project {
    let mut p = Project::default();
    let a = add(
        &mut p,
        "Router_3Gi",
        Profile::Router,
        None,
        Some(CustomLayout {
            copper: 3,
            fast_ethernet: 0,
            uplink: 0,
        }),
        250,
        150,
    );
    let b = add(
        &mut p,
        "ISR4331",
        Profile::Router,
        Some(EquipmentModel::Router4331),
        None,
        550,
        150,
    );
    let c = add(&mut p, "Router_2Gi", Profile::Router, None, None, 850, 150);
    let pc0 = add(&mut p, "PC_Left", Profile::Computer, None, None, 150, 340);
    let pc2 = add(
        &mut p,
        "PC_ThirdPort",
        Profile::Computer,
        None,
        None,
        350,
        340,
    );
    let pc1 = add(&mut p, "PC_Right", Profile::Computer, None, None, 950, 340);
    for (x, xp, y, yp) in [
        (a, 0, pc0, 0),
        (a, 1, b, 0),
        (a, 2, pc2, 0),
        (b, 1, c, 0),
        (c, 1, pc1, 0),
    ] {
        connect(&mut p, x, xp, y, yp);
    }
    for (n, k, v) in [
        (a, 0, "10.1.0.1"),
        (a, 1, "10.2.0.1"),
        (a, 2, "10.3.0.1"),
        (b, 0, "10.2.0.2"),
        (b, 1, "10.4.0.1"),
        (c, 0, "10.4.0.2"),
        (c, 1, "10.5.0.1"),
    ] {
        ip(&mut p, n, k, v);
    }
    host(&mut p, pc0, "10.1.0.10", Some("10.1.0.1"));
    host(&mut p, pc1, "10.5.0.10", Some("10.5.0.1"));
    host(&mut p, pc2, "10.3.0.10", Some("10.3.0.1"));
    routes(
        &mut p,
        a,
        &[("10.4.0.0", "10.2.0.2"), ("10.5.0.0", "10.2.0.2")],
    );
    routes(
        &mut p,
        b,
        &[
            ("10.1.0.0", "10.2.0.1"),
            ("10.3.0.0", "10.2.0.1"),
            ("10.5.0.0", "10.4.0.2"),
        ],
    );
    routes(
        &mut p,
        c,
        &[
            ("10.1.0.0", "10.4.0.1"),
            ("10.2.0.0", "10.4.0.1"),
            ("10.3.0.0", "10.4.0.1"),
        ],
    );
    p
}
fn switching() -> Project {
    let mut p = Project::default();
    let left = add(&mut p, "PC_Left", Profile::Computer, None, None, 100, 150);
    let l3 = add(
        &mut p,
        "L3_Switch",
        Profile::Switch,
        Some(EquipmentModel::GenericL3Switch),
        None,
        275,
        150,
    );
    let poe = add(
        &mut p,
        "PoE_Switch",
        Profile::Switch,
        Some(EquipmentModel::GenericPoeSwitch),
        None,
        450,
        150,
    );
    let modular = add(
        &mut p,
        "Modular_Switch",
        Profile::Switch,
        Some(EquipmentModel::GenericFiberSwitch),
        None,
        625,
        150,
    );
    let bridge = add(&mut p, "Bridge", Profile::Bridge, None, None, 800, 150);
    let hub = add(&mut p, "Hub", Profile::Hub, None, None, 800, 330);
    let rep = add(&mut p, "Repeater", Profile::Repeater, None, None, 450, 330);
    let right = add(&mut p, "PC_Right", Profile::Computer, None, None, 100, 330);
    for (a, ap, b, bp) in [
        (left, 0, l3, 0),
        (l3, 1, poe, 0),
        (poe, 1, modular, 0),
        (modular, 1, bridge, 0),
        (bridge, 1, hub, 0),
        (hub, 1, rep, 0),
        (rep, 1, right, 0),
    ] {
        connect(&mut p, a, ap, b, bp);
    }
    host(&mut p, left, "192.168.80.10", None);
    host(&mut p, right, "192.168.80.20", None);
    p
}
fn custom() -> Project {
    let mut p = Project::default();
    let r = add(
        &mut p,
        "Mixed_Router",
        Profile::Router,
        None,
        Some(CustomLayout {
            copper: 4,
            fast_ethernet: 2,
            uplink: 0,
        }),
        400,
        160,
    );
    for (i, k) in [0, 1, 2, 3, 13, 14].iter().copied().enumerate() {
        let pc = add(
            &mut p,
            &format!("PC{i}"),
            Profile::Computer,
            None,
            None,
            100 + 150 * i as i32,
            340,
        );
        connect(&mut p, r, k, pc, 0);
        ip(&mut p, r, k, &format!("172.16.{i}.1"));
        host(
            &mut p,
            pc,
            &format!("172.16.{i}.10"),
            Some(&format!("172.16.{i}.1")),
        );
    }
    p
}
fn isolated(
    profile: Profile,
    model: Option<EquipmentModel>,
    layout: Option<CustomLayout>,
) -> Project {
    let mut p = Project::default();
    let r = add(&mut p, "Device", profile, model, layout, 400, 200);
    let a = add(&mut p, "PC_Left", Profile::Computer, None, None, 200, 360);
    let b = add(&mut p, "PC_Right", Profile::Computer, None, None, 600, 360);
    connect(&mut p, r, 0, a, 0);
    connect(&mut p, r, 1, b, 0);
    if profile == Profile::Router {
        ip(&mut p, r, 0, "10.1.0.1");
        ip(&mut p, r, 1, "10.2.0.1");
        host(&mut p, a, "10.1.0.10", Some("10.1.0.1"));
        host(&mut p, b, "10.2.0.10", Some("10.2.0.1"));
    } else {
        host(&mut p, a, "10.1.0.10", None);
        host(&mut p, b, "10.1.0.20", None);
    }
    p
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args_os()
        .nth(1)
        .ok_or("usage: export_model_matrix OUT_DIR")?;
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir)?;
    for (name, p) in [
        ("Single-1941", isolated(Profile::Router, None, None)),
        (
            "Single-2911",
            isolated(
                Profile::Router,
                None,
                Some(CustomLayout {
                    copper: 3,
                    fast_ethernet: 0,
                    uplink: 0,
                }),
            ),
        ),
        (
            "Single-ISR4331",
            isolated(Profile::Router, Some(EquipmentModel::Router4331), None),
        ),
        ("Single-Hub", isolated(Profile::Hub, None, None)),
        ("Single-Repeater", isolated(Profile::Repeater, None, None)),
        ("Single-Bridge", isolated(Profile::Bridge, None, None)),
        (
            "Single-SwitchPT",
            isolated(
                Profile::Switch,
                Some(EquipmentModel::GenericFiberSwitch),
                None,
            ),
        ),
        (
            "Single-3650",
            isolated(Profile::Switch, Some(EquipmentModel::GenericL3Switch), None),
        ),
        ("Routers", routers()),
        ("Switching", switching()),
        ("Mixed-Chassis", custom()),
    ] {
        let cnl = dir.join(format!("{name}.cnl"));
        if cnl.exists() {
            return Err("fixture exists".into());
        }
        netlab_project_format::save(&cnl, &p).map_err(|e| format!("{e:?}"))?;
        let preview = netlab_project_format::native_pkt::preview(&p)?;
        for w in &preview.warnings {
            eprintln!("{name}: {w}");
        }
        preview.save(&dir.join(format!("{name}.pkt")))?;
    }
    Ok(())
}
