use netlab_topology::{
    Endpoint, Project,
    ipv6::{Address, HostGateway, Interface},
    ripng::Mode,
};
use std::net::Ipv6Addr;

#[path = "stage12_layout.rs"]
mod layout;

pub const LEFT: &str = "2001:db8:20::a";
pub const RIGHT: &str = "2001:db8:40::c";

pub fn laboratory() -> (Project, Endpoint, Endpoint, [Endpoint; 3]) {
    let (mut project, a, b, [r0, r1, r2]) = layout::linear_routers();
    let other = |at| Endpoint { port: 1, ..at };
    let ip = |text: &str| text.parse::<Ipv6Addr>().unwrap();
    for (at, global, local, mode) in [
        (a, LEFT, "fe80::a", None),
        (r0, "2001:db8:20::1", "fe80::1", Some(Mode::Passive)),
        (other(r0), "2001:db8:21::1", "fe80::1", Some(Mode::Active)),
        (r1, "2001:db8:21::2", "fe80::2", Some(Mode::Active)),
        (other(r1), "2001:db8:31::1", "fe80::1", Some(Mode::Active)),
        (r2, "2001:db8:31::2", "fe80::2", Some(Mode::Active)),
        (other(r2), "2001:db8:40::1", "fe80::1", Some(Mode::Passive)),
        (b, RIGHT, "fe80::c", None),
    ] {
        project
            .set_running_interface_ipv6(
                at,
                Interface::new(Address::new(ip(global), 64), Address::new(ip(local), 64)),
            )
            .unwrap();
        if let Some(mode) = mode {
            project.set_running_ripng_mode(at, Some(mode)).unwrap();
        } else {
            project
                .set_running_ipv6_gateway(
                    at.node,
                    Some(HostGateway {
                        port: at.port,
                        next_hop: ip("fe80::1"),
                    }),
                )
                .unwrap();
        }
    }
    (project, a, b, [r0, r1, r2])
}
