use netlab_packet_core::ipv6::{ExchangeKind, request_configured_ipv6_information};
use netlab_topology::{
    Applied, Command, Endpoint, Position, Profile, Project,
    ipv6::{Address, DhcpDns, Discovery, Interface},
};
use std::io::Cursor;

#[test]
fn configured_stateless_dns_survives_reopen_but_does_not_assign_a_gateway() {
    let mut scheme = Project::default();
    let mut device = |name: &str, profile| {
        let Applied::NodeAdded(node) = scheme
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let pc = device("PC", Profile::Computer);
    let server = device("Resolver", Profile::Server);
    scheme
        .apply(Command::Connect {
            a: pc,
            b: server,
            cable: None,
        })
        .unwrap();
    scheme
        .set_running_ipv6_discovery(pc, Some(Discovery::Automatic {}))
        .unwrap();
    scheme
        .set_running_interface_ipv6(
            server,
            Interface::new(None, Address::new("fe80::2".parse().unwrap(), 64)),
        )
        .unwrap();
    let dns = "2001:db8::53".parse().unwrap();
    scheme
        .set_running_dhcpv6_dns(server, Some(DhcpDns::new(vec![dns]).unwrap()))
        .unwrap();
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &scheme).unwrap();
    let reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(scheme, reopened);
    let report = request_configured_ipv6_information(&reopened, pc, [2, 1, 0]).unwrap();
    assert_eq!(report.replies.len(), 1);
    assert_eq!(report.replies[0].resolvers, [dns]);
    assert_eq!(report.exchanges[1].kind, ExchangeKind::DhcpReply);
    assert!(reopened.interface_ipv6(pc, false).is_none());
    assert!(reopened.ipv6_gateway(pc.node, false).is_none());
}

#[path = "../examples/support/stage12_dhcpv6.rs"]
mod switched_fixture;

#[test]
fn stateful_and_stateless_dhcpv6_survive_cnl_reopen_without_persisting_leases() {
    for isolated in [false, true] {
        let (archive, _) = switched_fixture::checked_archive(isolated);
        assert!(!archive.is_empty());
    }
}

#[test]
fn routed_dhcpv6_archive_preserves_manual_routes_but_never_invents_one() {
    for gateway in [true, false] {
        let (archive, _) = switched_fixture::routed_archive(gateway);
        assert!(!archive.is_empty());
    }
}

#[test]
fn routed_dhcpv6_renewal_archive_keeps_the_route_usable_past_the_original_expiry() {
    let (archive, _) = switched_fixture::renewal_archive();
    assert!(!archive.is_empty());
}
