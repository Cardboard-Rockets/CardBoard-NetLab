//! TEST-ROUTE-03 (router-on-a-stick portion): synthetic, offline topology.
use netlab_packet_core::{Action, Drop, TraceOutcome, project_echo, project_trace_route};
#[path = "../examples/support/router_trunk.rs"]
mod router_trunk;

use netlab_topology::{
    Endpoint, subinterface,
    vlan::{Allowed, Id, Port},
};
use router_trunk::{CLIENTS, GATEWAYS, Lab};
use std::{io::Cursor, num::NonZeroU16};

#[test]
fn saved_router_trunk_reopens_with_running_and_startup_lanes_independent() {
    let Lab {
        mut project,
        clients,
        router,
        switch,
    } = router_trunk::setup();
    let parent = Endpoint {
        node: router,
        port: 0,
    };
    let vlans = [10, 20].map(|vid| Id::new(vid).unwrap());
    let mut switch_config = project.switch_vlan(switch, false).unwrap().clone();
    let router_config = project.subinterfaces(router, false).unwrap().clone();
    let mut missing = router_config.clone();
    missing
        .remove(subinterface::Id {
            parent: 0,
            vlan: vlans[1],
        })
        .unwrap();
    project
        .set_running_subinterfaces(router, missing.clone())
        .unwrap();
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let mut reopened = netlab_project_format::read_from(Cursor::new(bytes))
        .unwrap()
        .project;
    assert_eq!(project, reopened);
    assert_eq!(reopened.subinterfaces(router, false), Some(&missing));
    assert_eq!(reopened.subinterfaces(router, true), Some(&router_config));
    assert!(reopened.interface_ipv4(parent, false).is_none());
    let rejected = project_echo(&reopened, clients[1], CLIENTS[0]).unwrap();
    assert!(rejected.rtt.is_none());
    assert!(rejected.trace.iter().any(|e| matches!(e.action,
        Action::Dropped { at, reason: Drop::VlanFiltered } if at == parent)));
    reopened.restore_startup(router).unwrap();
    for (i, &client) in clients.iter().enumerate() {
        let target = CLIENTS[1 - i];
        assert!(
            project_echo(&reopened, client, target)
                .unwrap()
                .rtt
                .is_some()
        );
        let trace =
            project_trace_route(&reopened, client, target, NonZeroU16::new(3).unwrap()).unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].outcome, TraceOutcome::ExpiredAt(GATEWAYS[i]));
        assert!(
            matches!(trace[1].outcome, TraceOutcome::Reached { address, .. } if address == target)
        );
    }
    switch_config.set_port(
        24,
        Port::Trunk {
            native: vlans[0],
            allowed: Allowed::Only(vlans.into()),
        },
    );
    reopened
        .set_running_switch_vlan(switch, switch_config)
        .unwrap();
    let native = project_echo(&reopened, clients[0], CLIENTS[1]).unwrap();
    assert!(native.rtt.is_none());
    assert!(native.trace.iter().any(|e| matches!(e.action,
        Action::Dropped { at, reason: Drop::VlanFiltered } if at == parent)));
}
