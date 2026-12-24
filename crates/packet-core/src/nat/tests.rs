use super::*;
use netlab_topology::{nat::Mapping, routing::Network};

fn socket(net: [u8; 3], host: u8, port: u16) -> Socket {
    Socket {
        address: [net[0], net[1], net[2], host].into(),
        port: NonZeroU16::new(port).unwrap(),
    }
}

const LAN: [u8; 3] = [192, 0, 2];
const WAN: [u8; 3] = [198, 51, 100];
const ALIASES: [u8; 3] = [203, 0, 113];

fn source() -> Network {
    Network::new(socket(LAN, 0, 1).address, 24).unwrap()
}

fn flow(host: u8, remote: u8) -> Flow {
    Flow {
        transport: Transport::Tcp,
        local: socket(LAN, host, 12345),
        remote: socket(WAN, remote, 443),
    }
}

fn send(table: &mut Table, tick: u64, flow: Flow) -> Decision {
    table.outbound(Tick(tick), 1, 2, flow, |_| true)
}

fn reply(table: &mut Table, tick: u64, flow: Flow, alias: Socket) -> Decision {
    table.inbound(
        Tick(tick),
        2,
        Flow {
            local: alias,
            ..flow
        },
    )
}

fn pat() -> Config {
    Config::new(
        vec![1],
        vec![2],
        vec![],
        Some(Dynamic::Pat {
            source: source(),
            address: socket(ALIASES, 40, 1).address,
            first_port: NonZeroU16::new(4000).unwrap(),
            last_port: NonZeroU16::new(4001).unwrap(),
        }),
    )
    .unwrap()
}

#[test]
fn pat_separates_two_hosts_and_only_reverses_exact_peers() {
    let mut table = Table::new(pat());
    let a = flow(7, 1);
    let b = flow(8, 1);
    let alias_a = socket(ALIASES, 40, 4000);
    let alias_b = socket(ALIASES, 40, 4001);
    assert_eq!(
        table.outbound(Tick(1), 1, 2, a, |_| false),
        Decision::Translate(alias_a)
    );
    assert_eq!(reply(&mut table, 2, a, alias_a), Decision::Unavailable);
    assert_eq!(send(&mut table, 3, a), Decision::Translate(alias_a));
    assert_eq!(send(&mut table, 3, b), Decision::Translate(alias_b));
    assert_eq!(send(&mut table, 3, flow(9, 1)), Decision::Unavailable);
    assert_eq!(
        reply(&mut table, 4, a, alias_a),
        Decision::Translate(a.local)
    );
    assert_eq!(
        reply(&mut table, 4, b, alias_b),
        Decision::Translate(b.local)
    );
    assert_eq!(
        reply(&mut table, 4, flow(7, 2), alias_a),
        Decision::Unavailable
    );
    assert_eq!(
        reply(
            &mut table,
            4,
            Flow {
                transport: Transport::Udp,
                ..a
            },
            alias_a
        ),
        Decision::Unavailable
    );
    assert_eq!(
        reply(&mut table, 5, a, socket(ALIASES, 40, 4090)),
        Decision::Unavailable
    );
    assert_eq!(reply(&mut table, 60_003, a, alias_a), Decision::Unavailable);
    let next = flow(9, 3);
    assert_eq!(send(&mut table, 1, next), Decision::Translate(alias_a));
    assert_eq!(reply(&mut table, 60_004, a, alias_a), Decision::Unavailable);
    assert_eq!(
        reply(&mut table, 60_004, next, alias_a),
        Decision::Translate(next.local)
    );
}

#[test]
fn identical_configuration_keeps_leases_and_changed_configuration_clears_them() {
    let mut table = Table::new(pat());
    let a = flow(7, 1);
    let alias = socket(ALIASES, 40, 4000);
    send(&mut table, 10, a);
    table.set_config(pat());
    assert_eq!(
        reply(&mut table, 11, a, alias),
        Decision::Translate(a.local)
    );
    let change = Config::new(vec![1, 3], vec![2], vec![], pat().dynamic().cloned()).unwrap();
    table.set_config(change);
    assert_eq!(reply(&mut table, 12, a, alias), Decision::Unavailable);
    assert_eq!(
        table.outbound(Tick(12), 2, 1, a, |_| true),
        Decision::Unchanged
    );
    assert_eq!(
        table.inbound(Tick(12), 1, Flow { local: alias, ..a }),
        Decision::Unchanged
    );
}

#[test]
fn static_precedes_pool_and_pool_is_one_address_per_host_with_exact_return_flows() {
    let custom = Config::new(
        vec![1],
        vec![2],
        vec![Mapping {
            inside: flow(6, 1).local.address,
            translated: socket(ALIASES, 41, 1).address,
        }],
        Some(Dynamic::Pool {
            source: source(),
            addresses: vec![
                socket(ALIASES, 43, 1).address,
                socket(ALIASES, 42, 1).address,
            ],
        }),
    )
    .unwrap();
    let mut table = Table::new(custom);
    let a = flow(7, 1);
    let b = flow(7, 2);
    let alias_a = socket(ALIASES, 42, 12345);
    let alias_b = socket(ALIASES, 43, 12345);
    let static_alias = socket(ALIASES, 41, 12345);
    assert_eq!(
        send(&mut table, 1, flow(6, 1)),
        Decision::Translate(static_alias)
    );
    assert_eq!(
        reply(&mut table, 2, flow(6, 2), static_alias),
        Decision::Translate(flow(6, 1).local)
    );
    assert_eq!(send(&mut table, 3, a), Decision::Translate(alias_a));
    assert_eq!(reply(&mut table, 3, b, alias_a), Decision::Unavailable);
    assert_eq!(send(&mut table, 4, b), Decision::Translate(alias_a));
    assert_eq!(
        reply(&mut table, 4, b, alias_a),
        Decision::Translate(b.local)
    );
    assert_eq!(
        send(&mut table, 5, flow(8, 1)),
        Decision::Translate(alias_b)
    );
    assert_eq!(send(&mut table, 5, flow(9, 1)), Decision::Unavailable);
    assert_eq!(
        send(&mut table, 60_004, flow(9, 1)),
        Decision::Translate(alias_a)
    );
    assert_eq!(
        reply(&mut table, 60_004, flow(7, 2), alias_a),
        Decision::Unavailable
    );
}

#[test]
fn table_pressure_keeps_existing_flows_but_refuses_new_ones() {
    let config = Config::new(
        vec![1],
        vec![2],
        vec![],
        Some(Dynamic::Pool {
            source: source(),
            addresses: vec![socket(ALIASES, 42, 1).address],
        }),
    )
    .unwrap();
    let mut table = Table::new(config);
    for port in 1..=u16::try_from(MAX_FLOWS).unwrap() {
        let flow = Flow {
            remote: socket(WAN, 1, port),
            ..flow(7, 1)
        };
        assert!(matches!(send(&mut table, 1, flow), Decision::Translate(_)));
    }
    assert_eq!(table.bindings.len(), MAX_FLOWS);
    assert_eq!(send(&mut table, 2, flow(7, 1)), Decision::Unavailable);
    let first = Flow {
        remote: socket(WAN, 1, 1),
        ..flow(7, 1)
    };
    assert!(matches!(send(&mut table, 2, first), Decision::Translate(_)));
    assert!(matches!(
        send(&mut table, 60_001, flow(7, 1)),
        Decision::Translate(_)
    ));
    assert_eq!(table.bindings.len(), 2);
}
