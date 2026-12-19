use netlab_packet_core::{Action, DhcpSession, dhcp::Pool};
use netlab_topology::{Applied, Command, Endpoint, HostIpv4, Position, Profile, Project};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;

pub fn run(server_off: bool) -> ExitCode {
    let mut out = io::stdout().lock();
    match demo(server_off, &mut out) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "DHCP lab failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn demo(server_off: bool, out: &mut impl Write) -> Result<bool, String> {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let added = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 0 },
            })
            .map_err(|error| format!("{error:?}"))?;
        match added {
            Applied::NodeAdded(node) => Ok(Endpoint { node, port: 0 }),
            _ => Err("device was not added".to_string()),
        }
    };
    let server = add(Profile::Server, "DHCP Server", 0)?;
    let switch = add(Profile::Switch, "Switch", 160)?;
    let clients = [
        add(Profile::Computer, "PC A", 320)?,
        add(Profile::Computer, "PC B", 480)?,
    ];
    for (port, a) in [server, clients[0], clients[1]].into_iter().enumerate() {
        project
            .apply(Command::Connect {
                a,
                b: Endpoint {
                    node: switch.node,
                    port: port as u16,
                },
                cable: None,
            })
            .map_err(|error| format!("{error:?}"))?;
    }
    let ip = |last| Ipv4Addr::new(192, 168, 10, last);
    let server_ip = HostIpv4::new(ip(2), 24).map_err(|error| format!("{error:?}"))?;
    project
        .set_running_host_ipv4(server.node, Some(server_ip))
        .and_then(|_| project.set_power(server.node, !server_off))
        .map_err(|error| format!("{error:?}"))?;
    let pool = Pool::new(ip(10), 24, 2, None, None, &[]).map_err(|error| format!("{error:?}"))?;
    let mut service =
        DhcpSession::new(&project, server, pool).map_err(|error| format!("{error:?}"))?;
    for (index, client) in clients.into_iter().enumerate() {
        let report = service
            .acquire(client, index as u32 + 1)
            .map_err(|error| format!("{error:?}"))?;
        for entry in report.trace {
            let result = match entry.action {
                Action::DhcpMessage { message, .. } => {
                    writeln!(out, "tick={} DHCP {message:?}", entry.time.0)
                }
                Action::Dropped { reason, .. } => {
                    writeln!(out, "tick={} drop: {reason:?}", entry.time.0)
                }
                _ => continue,
            };
            result.map_err(|error| error.to_string())?;
        }
        let Some(address) = report.address else {
            writeln!(out, "PC {} did not receive an address", index + 1)
                .map_err(|error| error.to_string())?;
            return Ok(false);
        };
        writeln!(
            out,
            "PC {} lease {}/{}",
            index + 1,
            address.lease.address,
            address.prefix
        )
        .map_err(|error| error.to_string())?;
    }
    let Some(peer) = service.address(clients[1]) else {
        return Ok(false);
    };
    let peer_echo = service
        .echo(clients[0], peer.lease.address)
        .map_err(|error| format!("{error:?}"))?;
    let server_echo = service
        .echo(clients[1], ip(2))
        .map_err(|error| format!("{error:?}"))?;
    let (Some(peer_rtt), Some(server_rtt)) = (peer_echo.rtt, server_echo.rtt) else {
        writeln!(out, "virtual ping failed").map_err(|error| error.to_string())?;
        return Ok(false);
    };
    writeln!(
        out,
        "PC-to-PC reply: {} ticks; PC-to-server reply: {} ticks",
        peer_rtt.0, server_rtt.0
    )
    .map_err(|error| error.to_string())?;
    Ok(true)
}
