//! Local L3 switch lab: CNL archive, startup restore, ping and traceroute.
use netlab_packet_core::{Action, Protocol, TraceOutcome, project_echo, project_trace_route};
use std::{io::Cursor, num::NonZeroU16};

#[path = "../examples/support/switch_gateways.rs"]
mod switch_gateways;

#[test]
fn saved_switch_gateways_route_and_trace_after_startup_restore() {
    let lab = switch_gateways::setup();
    let switch = lab.switch;
    let clients = lab.clients;
    let project = lab.disable_second();
    let mut reopened = netlab_project_format::read_from(
        netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap(),
    )
    .unwrap()
    .project;
    assert_eq!(project, reopened);
    assert!(
        project_echo(&reopened, clients[0].node, clients[1].address)
            .unwrap()
            .rtt
            .is_none()
    );
    let limit = NonZeroU16::new(3).unwrap();
    let before =
        project_trace_route(&reopened, clients[0].node, clients[1].address, limit).unwrap();
    assert!(
        before
            .iter()
            .all(|hop| hop.outcome == TraceOutcome::NoResponse)
    );
    reopened.restore_startup(switch).unwrap();
    assert_eq!(
        reopened.switch_interfaces(switch, false),
        lab.project.switch_interfaces(switch, false)
    );
    for (i, &source) in clients.iter().enumerate() {
        let destination = clients[1 - i];
        let report = project_echo(&reopened, source.node, destination.address).unwrap();
        assert!(report.rtt.is_some());
        assert!(!report.trace.iter().any(|e| matches!(
            e.action,
            Action::Sent {
                protocol: Protocol::TimeExceeded,
                ..
            }
        )));
        let trace =
            project_trace_route(&reopened, source.node, destination.address, limit).unwrap();
        assert_eq!(trace.len(), 2);
        assert_eq!(trace[0].ttl, 1);
        assert_eq!(trace[0].outcome, TraceOutcome::ExpiredAt(source.gateway));
        assert_eq!(trace[1].ttl, 2);
        assert!(
            matches!(trace[1].outcome, TraceOutcome::Reached { address, .. } if address == destination.address)
        );
    }
}

#[test]
fn connected_switch_gateways_carry_virtual_dns_and_tcp_after_reopen() {
    use netlab_packet_core::{Host, TcpFlags, UdpBinding, dns, tcp};
    use netlab_topology::Endpoint;

    let lab = switch_gateways::setup();
    let hosts = lab.clients.map(|client| Host {
        port: Endpoint {
            node: client.node,
            port: 0,
        },
        address: client.address,
        prefix: 24,
    });
    let reopen = |project| {
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), project).unwrap();
        netlab_project_format::read_from(bytes).unwrap().project
    };
    let ready = reopen(&lab.project);
    let disabled = reopen(&lab.disable_second());
    let client = hosts[0];
    let server = hosts[1];
    let ephemeral = NonZeroU16::new(53000).unwrap();
    let port = NonZeroU16::new(80).unwrap();
    let question = dns::Name::parse("lab.example").unwrap();
    let record = dns::Record {
        address: server.address,
        ttl: 30,
    };
    let mut zone = dns::Zone::default();
    assert!(zone.put(question.clone(), record));
    let query = |project| {
        dns::query(
            project,
            &hosts,
            UdpBinding {
                host: client.port,
                port: ephemeral,
            },
            server,
            Some(&zone),
            &question,
            1,
        )
        .unwrap()
    };
    let exchange = |project| {
        tcp::exchange(
            project,
            &hosts,
            Some(tcp::Listener {
                socket: tcp::Socket {
                    host: server.port,
                    port,
                },
                respond: &|data| [b"ok:".as_slice(), data].concat(),
            }),
            tcp::Send {
                from: tcp::Socket {
                    host: client.port,
                    port: ephemeral,
                },
                destination: server.address,
                port,
                data: b"NetLab",
            },
        )
        .unwrap()
    };
    let routed = |entry: &netlab_packet_core::Entry, egress, source, target| {
        matches!(entry.action, Action::Sent { from, headers, .. }
            if from == (Endpoint { node: lab.switch, port: egress })
                && headers.addresses() == (source, target)
                && headers.ipv4().is_some_and(|(ttl, _)| ttl == 63)
                && headers.vlan().is_none())
    };
    let dns = query(&ready);
    assert_eq!(dns.outcome, dns::Outcome::Address(record));
    assert!(dns.query.trace.iter().any(|e| routed(e, 1, client.address, server.address)
        && matches!(e.action, Action::Sent { protocol: Protocol::Udp { destination, .. }, .. } if destination.get() == 53)));
    assert!(dns.reply.unwrap().trace.iter().any(|e| routed(e, 0, server.address, client.address)
        && matches!(e.action, Action::Sent { protocol: Protocol::Udp { source, .. }, .. } if source.get() == 53)));
    let tcp = exchange(&ready);
    assert_eq!(tcp.outcome, tcp::Outcome::Received(b"ok:NetLab".to_vec()));
    for (egress, src, dst, flags) in [
        (1, client.address, server.address, TcpFlags::Syn),
        (0, server.address, client.address, TcpFlags::SynAck),
    ] {
        assert!(tcp.trace.iter().any(|e| routed(e, egress, src, dst)
            && matches!(e.action, Action::Sent { protocol: Protocol::Tcp(header), .. } if header.flags == flags)));
    }
    let no_dns = query(&disabled);
    assert_eq!(no_dns.outcome, dns::Outcome::Timeout);
    assert!(
        !no_dns
            .query
            .trace
            .iter()
            .any(|e| routed(e, 1, client.address, server.address))
    );
    let no_tcp = exchange(&disabled);
    assert!(matches!(no_tcp.outcome, tcp::Outcome::Failed(_)));
    assert!(
        !no_tcp
            .trace
            .iter()
            .any(|e| routed(e, 1, client.address, server.address))
    );
}
