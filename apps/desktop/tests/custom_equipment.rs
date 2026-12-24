use netlab_topology::{
    Applied, Command, CustomLayout, Endpoint, Error, HostIpv4, Medium, Position, Profile, Project,
};
use std::io::Cursor;

#[test]
fn custom_router_retains_port_ids_and_never_removes_cables_or_startup_settings() {
    let mut project = Project::default();
    let layout = CustomLayout {
        copper: 4,
        fast_ethernet: 0,
        uplink: 2,
    };
    let add = |name: &str, profile, layout| Command::AddCustom {
        profile,
        layout,
        name: name.into(),
        position: Position { x: 0, y: 0 },
    };
    assert_eq!(
        project.apply(add(
            "Invalid",
            Profile::Router,
            CustomLayout {
                copper: 9,
                fast_ethernet: 0,
                uplink: 0
            }
        )),
        Err(Error::InvalidCustomLayout)
    );
    assert_eq!(
        project.apply(add("Invalid", Profile::Computer, layout)),
        Err(Error::InvalidCustomLayout)
    );
    let Applied::NodeAdded(router) = project.apply(add("R1", Profile::Router, layout)).unwrap()
    else {
        panic!("expected virtual router");
    };
    let Applied::NodeAdded(switch) = project.apply(add("SW1", Profile::Switch, layout)).unwrap()
    else {
        panic!("expected virtual switch");
    };
    let uplink_id = CustomLayout::FIRST_UPLINK;
    assert_eq!(
        project
            .node(router)
            .unwrap()
            .port(uplink_id)
            .unwrap()
            .medium,
        Medium::Serial
    );
    assert_eq!(
        project
            .node(switch)
            .unwrap()
            .port(uplink_id)
            .unwrap()
            .medium,
        Medium::Fiber
    );
    assert!(matches!(
        project.apply(Command::Connect {
            a: Endpoint {
                node: router,
                port: uplink_id
            },
            b: Endpoint {
                node: switch,
                port: uplink_id
            },
            cable: None,
        }),
        Err(Error::IncompatiblePorts)
    ));
    project
        .apply(Command::Connect {
            a: Endpoint {
                node: router,
                port: 3,
            },
            b: Endpoint {
                node: switch,
                port: 0,
            },
            cable: Some(Medium::Copper),
        })
        .unwrap();
    let serial = Endpoint {
        node: router,
        port: uplink_id + 1,
    };
    let ipv4 = HostIpv4::new("192.0.2.1".parse().unwrap(), 30).unwrap();
    project
        .set_running_interface_ipv4(serial, Some(ipv4))
        .unwrap();
    project.copy_running_to_startup(router).unwrap();
    project.set_running_interface_ipv4(serial, None).unwrap();

    let expanded = CustomLayout {
        copper: 8,
        fast_ethernet: 0,
        uplink: 3,
    };
    assert_eq!(
        project.set_custom_layout(router, expanded),
        Err(Error::CustomLayoutRequiresPowerOff)
    );
    project.set_power(router, false).unwrap();
    let before = project.clone();
    assert_eq!(
        project.set_custom_layout(
            router,
            CustomLayout {
                copper: 3,
                fast_ethernet: 0,
                uplink: 2
            }
        ),
        Err(Error::CustomPortInUse)
    );
    assert_eq!(
        project.set_custom_layout(
            router,
            CustomLayout {
                copper: 4,
                fast_ethernet: 0,
                uplink: 1
            }
        ),
        Err(Error::CustomPortInUse)
    );
    assert_eq!(project, before);
    project.set_custom_layout(router, expanded).unwrap();
    assert_eq!(project.interface_ipv4(serial, true), Some(ipv4));
    assert_eq!(
        project
            .node(router)
            .unwrap()
            .port(serial.port)
            .unwrap()
            .name,
        "Serial0/1"
    );
    assert_eq!(project.node(router).unwrap().ports().iter().count(), 12);
    let cloned = project
        .copy_device(router, "R2".into(), Position { x: 200, y: 0 })
        .unwrap();
    assert_eq!(
        project.node(cloned).unwrap().custom_layout(),
        Some(expanded)
    );
    assert_eq!(project.links().count(), 1);
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    assert_eq!(
        netlab_project_format::read_from(archive).unwrap().project,
        project
    );
}

#[test]
fn mixed_ethernet_chassis_preserves_identity_negotiation_and_cli_after_reopen() {
    use netlab_topology::{CopperWiring, Duplex};
    let mut project = Project::default();
    let layout = CustomLayout {
        copper: 1,
        fast_ethernet: 2,
        uplink: 1,
    };
    let Applied::NodeAdded(router) = project
        .apply(Command::AddCustom {
            profile: Profile::Router,
            layout,
            name: "R-Mixed".into(),
            position: Position { x: 0, y: 0 },
        })
        .unwrap()
    else {
        panic!("router")
    };
    let Applied::NodeAdded(switch) = project
        .apply(Command::AddCustom {
            profile: Profile::Switch,
            layout,
            name: "SW-Mixed".into(),
            position: Position { x: 100, y: 0 },
        })
        .unwrap()
    else {
        panic!("switch")
    };
    let fa = CustomLayout::FIRST_FAST;
    let r = project.node(router).unwrap();
    assert_eq!(r.port(0).unwrap().name, "GigabitEthernet0/0");
    assert_eq!(r.port(8).unwrap().name, "Serial0/0");
    assert_eq!(r.port(12).unwrap().name, "Console");
    assert_eq!(r.port(fa).unwrap().name, "FastEthernet0/0");
    assert_eq!(r.max_copper_speed(fa), Some(100));
    let a = Endpoint {
        node: router,
        port: fa,
    };
    let b = Endpoint {
        node: switch,
        port: 0,
    };
    project
        .apply(Command::Connect {
            a,
            b,
            cable: Some(Medium::Copper),
        })
        .unwrap();
    assert_eq!(
        project.negotiate_copper(a, b, CopperWiring::Auto),
        Some(Ok((100, Duplex::Full)))
    );
    let mut cli = netlab_device_cli::Session::default();
    for line in [
        "enable",
        "configure terminal",
        "interface Fa0/0",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
        "interface Gi0/0",
        "ip address 192.168.2.1 255.255.255.0",
        "end",
    ] {
        cli.execute(&mut project, router, line).unwrap();
    }
    assert_eq!(
        project
            .interface_ipv4(a, false)
            .unwrap()
            .address()
            .to_string(),
        "192.168.1.1"
    );
    assert_eq!(
        project
            .interface_ipv4(
                Endpoint {
                    node: router,
                    port: 0
                },
                false
            )
            .unwrap()
            .address()
            .to_string(),
        "192.168.2.1"
    );
    let mut sw_cli = netlab_device_cli::Session::default();
    for line in [
        "enable",
        "configure terminal",
        "interface Fa0/0",
        "shutdown",
    ] {
        sw_cli.execute(&mut project, switch, line).unwrap();
    }
    assert_eq!(
        project.enabled(
            Endpoint {
                node: switch,
                port: fa
            },
            false
        ),
        Some(false)
    );
    assert_eq!(project.enabled(b, false), Some(true));
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let restored = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(project, restored);
    project.set_power(router, false).unwrap();
    assert_eq!(
        project.set_custom_layout(
            router,
            CustomLayout {
                fast_ethernet: 0,
                ..layout
            }
        ),
        Err(Error::CustomPortInUse)
    );
}
