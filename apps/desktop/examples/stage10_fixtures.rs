//! Reproducible, offline representation of the ACL and inspection lab.
use netlab_device_cli::Session;
use netlab_packet_core::{Action, DhcpSession, Drop, TcpFlags, http};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    acl::Direction,
    http::{Config as HttpConfig, Path as HttpPath},
};
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

const INSIDE_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const OUTSIDE_WEB: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
const PAGE: &str = "<h1>NetLab – LAB-065</h1>";

type Result<T> = std::result::Result<T, String>;

fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|error| format!("{error:?}"))
}

fn add(project: &mut Project, profile: Profile, name: &str, x: i32, y: i32) -> Result<NodeId> {
    match checked(project.apply(Command::Add {
        profile,
        name: name.into(),
        position: Position { x, y },
    }))? {
        Applied::NodeAdded(node) => Ok(node),
        _ => Err("expected added node".into()),
    }
}

fn ep(node: NodeId, port: u16) -> Endpoint {
    Endpoint { node, port }
}

fn configure(project: &mut Project, router: NodeId, commands: &[&str]) -> Result<()> {
    let mut cli = Session::default();
    for line in ["enable", "configure terminal"]
        .into_iter()
        .chain(commands.iter().copied())
    {
        cli.execute(project, router, line)
            .map_err(|e| format!("{line}: {e:?}"))?;
    }
    Ok(())
}

struct Lab {
    project: Project,
    inside: Endpoint,
    boundary: [Endpoint; 2],
    outside: Endpoint,
}

fn build() -> Result<Lab> {
    let mut project = Project::default();
    let inside = ep(
        add(&mut project, Profile::Computer, "Inside DHCP", 160, 300)?,
        0,
    );
    let switch = add(&mut project, Profile::Switch, "Inside switch", 320, 300)?;
    let edge = add(&mut project, Profile::Router, "Inside edge", 490, 300)?;
    let peer = add(&mut project, Profile::Router, "Outside router", 690, 300)?;
    let outside = ep(
        add(
            &mut project,
            Profile::Server,
            "Outside training web",
            870,
            300,
        )?,
        0,
    );
    let boundary = [ep(edge, 0), ep(edge, 1)];
    for (a, b) in [
        (inside, ep(switch, 0)),
        (ep(switch, 1), boundary[0]),
        (boundary[1], ep(peer, 0)),
        (ep(peer, 1), outside),
    ] {
        checked(project.apply(Command::Connect { a, b, cable: None }))?;
    }
    configure(
        &mut project,
        edge,
        &[
            "ip dhcp excluded-address 192.168.1.1 192.168.1.19",
            "ip dhcp pool Inside",
            "network 192.168.1.0 255.255.255.0",
            "default-router 192.168.1.1",
            "exit",
            "ip inspect name traffic tcp",
            "ip inspect name traffic icmp",
            "ip access-list extended OUTSIDE_IN",
            "deny ip any 192.168.1.0 0.0.0.255",
            "permit ip any any",
            "exit",
            "interface G0/0",
            "ip address 192.168.1.1 255.255.255.0",
            "ip inspect traffic in",
            "exit",
            "interface G0/1",
            "ip address 198.51.100.1 255.255.255.252",
            "ip access-group OUTSIDE_IN in",
            "exit",
            "ip route 192.0.2.0 255.255.255.0 198.51.100.2",
        ],
    )?;
    configure(
        &mut project,
        peer,
        &[
            "interface G0/0",
            "ip address 198.51.100.2 255.255.255.252",
            "exit",
            "interface G0/1",
            "ip address 192.0.2.1 255.255.255.0",
            "exit",
            "ip route 192.168.1.0 255.255.255.0 198.51.100.1",
        ],
    )?;
    checked(project.set_running_dhcp_client(inside.node, true))?;
    checked(
        project.set_running_host_ipv4(outside.node, Some(checked(HostIpv4::new(OUTSIDE_WEB, 24))?)),
    )?;
    checked(project.set_running_host_gateway(outside.node, Some(Ipv4Addr::new(192, 0, 2, 1))))?;
    let mut web = HttpConfig {
        enabled: true,
        ..Default::default()
    };
    checked(
        web.files
            .put(HttpPath::parse("/index.html").unwrap(), PAGE.into()),
    )?;
    checked(project.set_running_http_config(outside.node, Some(web)))?;
    for node in [edge, peer, inside.node, outside.node] {
        checked(project.copy_running_to_startup(node))?;
    }
    Ok(Lab {
        project,
        inside,
        boundary,
        outside,
    })
}

fn require(condition: bool, diagnostic: &str) -> Result<()> {
    condition.then_some(()).ok_or_else(|| diagnostic.to_owned())
}

fn verify(lab: &Lab, project: &Project, inspected: bool) -> Result<()> {
    let mut runtime = checked(DhcpSession::configured(project, lab.boundary[0]))?;
    let lease = checked(runtime.acquire(lab.inside, 65))?
        .address
        .ok_or("no virtual DHCP ACK")?;
    let inside_address = lease.lease.address;
    require(
        inside_address == Ipv4Addr::new(192, 168, 1, 20)
            && lease.router == Some(INSIDE_ROUTER)
            && project.host_gateway(lab.inside.node, false).is_none(),
        "expected the inside address and gateway from DHCP alone",
    )?;
    let ingress_deny = |action| {
        matches!(action, Action::Dropped { at, reason: Drop::AclDenied {
            direction: Direction::In, rule: Some(1) } } if at == lab.boundary[1])
    };
    let inside_echo = checked(runtime.echo(lab.inside, OUTSIDE_WEB))?;
    require(
        inside_echo.rtt.is_some() == inspected,
        "inside ping does not match inspection state",
    )?;
    let outside_echo = checked(runtime.echo(lab.outside, inside_address))?;
    require(
        outside_echo.rtt.is_none() && outside_echo.trace.iter().any(|e| ingress_deny(e.action)),
        "new incoming ping did not hit the configured ACL",
    )?;

    let mut paused = checked(runtime.start_echo(lab.inside, OUTSIDE_WEB))?;
    require(
        paused.matches_project(project),
        "paused DHCP probe belongs to a different project",
    )?;
    let mut observed = false;
    while paused.step() {
        observed |= paused
            .inspection_sessions()
            .any(|entry| entry.ingress == lab.boundary[0] && entry.source == inside_address);
    }
    require(
        observed == inspected
            && paused.view().rtt.is_some() == inspected
            && paused.inspection_sessions().count() == 0,
        "paused DHCP probe disagrees with the live inspection lifecycle",
    )?;

    let inside_web = runtime.browse(
        lab.inside,
        &http::Url::parse(&OUTSIDE_WEB.to_string()).unwrap(),
    );
    if inspected {
        let page = checked(inside_web.result)?;
        require(
            page.status == 200 && page.body == PAGE,
            "unexpected virtual HTTP response",
        )?;
        let tcp = inside_web.tcp.ok_or("HTTP trace absent")?;
        require(
            tcp.acl_hits
                .get(&(lab.boundary[1], Direction::In, Some(1)))
                .is_some_and(|hits| hits.inspection_returns == 4 && hits.denied == 0),
            "HTTP trace did not record the inspection gate decisions",
        )?;
        require(
            tcp.trace.iter().any(|e| {
                matches!(e.action,
            Action::TcpAccepted { header, .. } if header.flags == TcpFlags::SynAck)
            }),
            "no accepted SYN-ACK over the routed HTTP path",
        )?;
    } else {
        require(
            inside_web
                .tcp
                .is_some_and(|tcp| tcp.trace.iter().any(|e| ingress_deny(e.action)))
                && inside_web.result.is_err(),
            "HTTP reply did not require inspection",
        )?;
    }
    let outside_web = runtime.browse(
        lab.outside,
        &http::Url::parse(&inside_address.to_string()).unwrap(),
    );
    require(
        outside_web.result.is_err()
            && outside_web
                .tcp
                .is_some_and(|tcp| tcp.trace.iter().any(|e| ingress_deny(e.action))),
        "new incoming TCP connection did not hit the configured ACL",
    )?;
    Ok(())
}

fn archive(lab: &Lab) -> Result<Vec<u8>> {
    verify(lab, &lab.project, true)?;
    let bytes = checked(netlab_project_format::write_to(
        Cursor::new(Vec::new()),
        &lab.project,
    ))?
    .into_inner();
    let mut reopened = checked(netlab_project_format::read_from(Cursor::new(&bytes)))?.project;
    require(
        reopened == lab.project,
        "archive did not preserve the stage 10 project",
    )?;
    verify(lab, &reopened, true)?;
    let edge = lab.boundary[0].node;
    configure(
        &mut reopened,
        edge,
        &["interface G0/0", "no ip inspect traffic in", "exit"],
    )?;
    verify(lab, &reopened, false)?;
    checked(reopened.restore_startup(edge))?;
    verify(lab, &reopened, true)?;
    Ok(bytes)
}

#[test]
fn routed_acl_lab_with_dhcp_and_http_survives_reopen() -> Result<()> {
    archive(&build()?).map(|_| ())
}

fn main() -> Result<()> {
    let output = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("pass a new output directory")?;
    let bytes = archive(&build()?)?;
    checked(std::fs::create_dir(&output))?;
    let path = output.join("LAB-065.cnl");
    let mut dest = checked(
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path),
    )?;
    checked(dest.write_all(&bytes))?;
    println!("LAB-065: {}", path.display());
    Ok(())
}
