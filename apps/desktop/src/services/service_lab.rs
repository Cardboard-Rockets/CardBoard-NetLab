//! Shared routed service acceptance fixture: no saved client addressing or
//! static routes; DHCP and RIP packets establish the path used by each GUI.
use crate::{Change, Endpoint, Kind, NodeId, Tick, Workspace};
use netlab_topology::{DhcpPool, DnsConfig, DnsName, DnsRecord, HostIpv4, routing::Network};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

pub(crate) const SERVER: Ipv4Addr = Ipv4Addr::new(10, 20, 2, 20);
pub(crate) const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 20, 1, 10);
pub(crate) const NAME: &str = "services.netlab.test";

pub(crate) fn routed_lease() -> (Workspace, NodeId, NodeId) {
    routed_fixture(false)
}

fn routed_fixture(dai: bool) -> (Workspace, NodeId, NodeId) {
    let mut ws = Workspace::new();
    let mut add = |kind| {
        assert!(ws.add(kind));
        ws.selected.unwrap()
    };
    let pc = add(Kind::Pc);
    let r1 = add(Kind::Router);
    let r2 = add(Kind::Router);
    let server = add(Kind::Server);
    let end = |node, port| Endpoint { node, port };
    let access = if dai {
        let switch = add(Kind::Switch);
        assert!(ws.change(Change::Connect {
            a: end(pc, 0),
            b: end(switch, 0),
            cable: None
        }));
        ws.topology
            .set_running_dhcp_snooping(switch, Some(snooping(1)))
            .unwrap();
        end(switch, 1)
    } else {
        end(pc, 0)
    };
    for (a, b) in [
        (access, end(r1, 0)),
        (end(r1, 1), end(r2, 1)),
        (end(r2, 0), end(server, 0)),
    ] {
        assert!(ws.change(Change::Connect { a, b, cable: None }));
    }
    for (at, ip, prefix) in [
        (end(r1, 0), [10, 20, 1, 1], 24),
        (end(r2, 0), [10, 20, 2, 1], 24),
        (end(r1, 1), [10, 20, 3, 1], 30),
        (end(r2, 1), [10, 20, 3, 2], 30),
    ] {
        ws.topology
            .set_running_interface_ipv4(at, HostIpv4::new(ip.into(), prefix).ok())
            .unwrap();
    }
    ws.topology
        .set_running_host_ipv4(server, HostIpv4::new(SERVER, 24).ok())
        .unwrap();
    ws.topology
        .set_running_host_gateway(server, Some([10, 20, 2, 1].into()))
        .unwrap();
    ws.topology
        .set_running_dhcp_pool(
            end(r1, 0),
            Some(
                DhcpPool::new(
                    CLIENT,
                    24,
                    4,
                    Some([10, 20, 1, 1].into()),
                    Some(SERVER),
                    &[],
                )
                .unwrap(),
            ),
        )
        .unwrap();
    for router in [r1, r2] {
        ws.topology
            .set_running_rip_config(
                router,
                netlab_topology::rip::Config::new(
                    vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                    vec![0],
                ),
            )
            .unwrap();
    }
    let mut dns = DnsConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(dns.zone.put(
        DnsName::parse(NAME).unwrap(),
        DnsRecord {
            address: SERVER,
            ttl: 60
        }
    ));
    ws.topology
        .set_running_dns_config(server, Some(dns))
        .unwrap();
    let mut http = netlab_topology::http::Config {
        enabled: true,
        ..Default::default()
    };
    http.files
        .put(
            netlab_topology::http::Path::parse("/index.html").unwrap(),
            "<h1>Service fixture</h1>".into(),
        )
        .unwrap();
    ws.topology
        .set_running_http_config(server, Some(http))
        .unwrap();
    ws.topology
        .set_running_ftp_config(
            server,
            Some(netlab_topology::ftp::Config {
                enabled: true,
                allow_reader: true,
                allow_writer: true,
                ..Default::default()
            }),
        )
        .unwrap();
    ws.topology
        .set_running_tftp_config(
            server,
            Some(netlab_topology::tftp::Config {
                enabled: true,
                allow_writes: true,
                ..Default::default()
            }),
        )
        .unwrap();
    ws.topology
        .set_running_mail_config(
            server,
            netlab_topology::mail::Config::new(true, true, ["a@mail.example", "b@mail.example"]),
        )
        .unwrap();
    ws.topology
        .set_running_ntp_config(server, netlab_topology::ntp::Config::new(true, -750))
        .unwrap();
    ws.topology
        .set_running_syslog_config(server, netlab_topology::syslog::Config::new(true, 4))
        .unwrap();
    ws.topology
        .set_running_snmp_config(
            server,
            Some(netlab_topology::snmp::Config { enabled: true }),
        )
        .unwrap();
    ws.topology
        .set_running_aaa_config(
            server,
            Some(netlab_topology::aaa::Config {
                network_enabled: true,
                administration_enabled: true,
            }),
        )
        .unwrap();
    ws.topology
        .set_running_remote_console(
            server,
            netlab_topology::remote_console::Config::new(
                0,
                netlab_topology::remote_console::Profile::EitherExercise,
                30,
            ),
        )
        .unwrap();
    assert!(ws.auto_ipv4(pc, true));
    let lease = ws.acquire_ipv4(pc).unwrap().address.unwrap();
    assert_eq!(lease.lease.address, CLIENT);
    assert_eq!(lease.dns, Some(SERVER));
    let mut rip = netlab_packet_core::rip::Session::new(&ws.topology).unwrap();
    rip.advance(Tick(1_000_000 / netlab_simulation_core::MICROS_PER_TICK))
        .unwrap();
    assert!(
        rip.echo_with_dhcp(pc, SERVER, ws.dhcp.as_ref().map(|(_, runtime)| runtime))
            .unwrap()
            .rtt
            .is_some()
    );
    ws.rip = Some(rip);
    assert!(ws.topology.host_ipv4(pc, false).is_none());
    assert!(ws.topology.host_dns(pc, false).is_none());
    assert!(ws.topology.static_routes(r1, false).is_none());
    assert!(ws.topology.static_routes(r2, false).is_none());
    (ws, pc, server)
}

pub(crate) fn wait(mut complete: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !complete() {
        assert!(
            Instant::now() < deadline,
            "virtual service worker did not finish"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Drive the same clock as Desktop::update, past a periodic refresh.
pub(crate) fn stable_ticks(ws: &mut Workspace) {
    let start = Instant::now();
    let stamp = ws.service_stamp();
    let time = ws.rip.as_ref().unwrap().time();
    ws.rip_clock.enabled = false;
    assert!(!ws.poll_rip_clock(start));
    assert_eq!(ws.rip.as_ref().unwrap().time(), time);
    ws.rip_clock.enabled = true;
    for second in 0..35 {
        assert!(ws.poll_rip_clock(start + Duration::from_secs(second)));
        assert_eq!(ws.service_stamp(), stamp);
    }
    assert!(ws.rip.as_ref().unwrap().time() > time);
}

#[test]
fn rip_keeps_routes_across_local_edits_but_relearns_after_network_changes() {
    use netlab_topology::vfs::{FileName, Role, Write};
    let (mut ws, pc, server) = routed_lease();
    let router = ws
        .topology
        .nodes()
        .find(|(id, _)| ws.topology.rip_config(*id, false).is_some())
        .unwrap()
        .0;
    let lease = ws.dhcp_address(pc).unwrap();
    let rip = ws.rip.as_ref().unwrap();
    let time = rip.time();
    let routes = rip.routes(router).collect::<Vec<_>>();
    assert!(!routes.is_empty());
    let check = |ws: &Workspace| {
        let rip = ws.rip.as_ref().unwrap();
        assert_eq!(rip.time(), time);
        assert_eq!(rip.routes(router).collect::<Vec<_>>(), routes);
        assert_eq!(ws.dhcp_address(pc), Some(lease));
        assert!(
            rip.echo_with_dhcp(pc, SERVER, ws.dhcp.as_ref().map(|(_, d)| d))
                .unwrap()
                .rtt
                .is_some()
        );
    };
    let previous = ws.topology.clone();
    ws.topology
        .write_device_file(
            pc,
            Role::Editor,
            FileName::parse("audit.txt").unwrap(),
            Write::Create,
            vec![1],
        )
        .unwrap();
    ws.record_if_changed(previous);
    check(&ws);
    assert!(ws.history(false));
    check(&ws);
    assert!(ws.history(true));
    check(&ws);
    let previous = ws.topology.clone();
    ws.topology.copy_running_to_startup(router).unwrap();
    ws.record_if_changed(previous);
    check(&ws);
    let previous = ws.topology.clone();
    ws.topology
        .set_running_hostname(router, Some("Audit".into()))
        .unwrap();
    ws.record_if_changed(previous);
    check(&ws);
    let previous = ws.topology.clone();
    ws.topology.set_running_host_gateway(server, None).unwrap();
    ws.record_if_changed(previous);
    assert_eq!(ws.rip.as_ref().unwrap().time(), time);
    assert!(
        ws.rip
            .as_ref()
            .unwrap()
            .echo_with_dhcp(pc, SERVER, ws.dhcp.as_ref().map(|(_, d)| d))
            .unwrap()
            .rtt
            .is_none()
    );
    let previous = ws.topology.clone();
    ws.topology.set_running_rip_config(router, None).unwrap();
    ws.record_if_changed(previous);
    assert!(ws.rip.is_none());
}

fn snooping(trusted: u16) -> netlab_topology::dhcp_snooping::Config {
    use netlab_topology::{
        dhcp_snooping::{Config, VlanPolicy},
        vlan::Id,
    };
    Config::new(vec![VlanPolicy {
        vlan: Id::DEFAULT,
        trusted: vec![trusted],
        check_arp: true,
    }])
    .unwrap()
}

#[test]
fn routed_service_projection_preserves_dai_and_revokes_changed_trust() {
    use netlab_packet_core::{Action, Drop, dns, http};
    let (mut ws, pc, _) = routed_fixture(true);
    let before = ws.topology.clone();
    let name = DnsName::parse(NAME).unwrap();
    let client = Endpoint { node: pc, port: 0 };
    let browse = |ws: &Workspace| {
        http::browse_with_resolver(
            &ws.service_project(),
            client,
            &http::Url::parse(NAME).unwrap(),
            Some(SERVER),
        )
    };
    let row = ws.dhcp.as_ref().unwrap().1.switch_leases().next().unwrap();
    assert_eq!(row.lease.address, CLIENT);
    assert!(matches!(
        ws.lookup_dns_a(pc, &name).unwrap().outcome,
        dns::Outcome::Address(_)
    ));
    assert_eq!(browse(&ws).result.unwrap().status, 200);
    ws.dhcp
        .as_mut()
        .unwrap()
        .1
        .advance(Tick(row.lease.expires.0 - 1))
        .unwrap();
    assert!(ws.dhcp_address(pc).is_some());
    let reply = ws.lookup_dns_a(pc, &name).unwrap();
    assert_eq!(reply.outcome, dns::Outcome::Timeout);
    assert!(reply.query.trace.iter().any(|entry| matches!(
        entry.action,
        Action::Dropped {
            reason: Drop::DhcpArpBindingMismatch,
            ..
        }
    )));
    assert!(browse(&ws).result.is_err());
    assert_eq!(ws.topology, before);
    assert!(ws.topology.probe_arp().is_empty());
    let archive =
        netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology).unwrap();
    let reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert!(reopened.probe_arp().is_empty());
    assert!(reopened.host_ipv4(pc, false).is_none());

    let (mut ws, pc, _) = routed_fixture(true);
    let previous = ws.topology.clone();
    let switch = ws
        .dhcp
        .as_ref()
        .unwrap()
        .1
        .switch_leases()
        .next()
        .unwrap()
        .client_port
        .node;
    ws.topology
        .set_running_dhcp_snooping(switch, Some(snooping(2)))
        .unwrap();
    ws.record_if_changed(previous);
    assert!(ws.dhcp_address(pc).is_none());
    assert!(ws.service_project().probe_arp().is_empty());
    assert!(ws.lookup_dns_a(pc, &name).is_err());
    assert!(ws.acquire_ipv4(pc).is_err());
}
