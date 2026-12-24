//! Linux WAN adapter. Read-only iproute2 lookups follow the actual policy
//! routing table (including full-tunnel VPN), not necessarily the main table.
//! Unknown/rejected/local/multipath routes fail closed. No shell or host DNS.
use super::SystemRoute;
use std::net::Ipv4Addr;

pub(super) fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name != "lo"
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

#[derive(Debug, PartialEq, Eq)]
enum Prefix {
    Default,
    LowerHalf,
    UpperHalf,
}

fn route_fields(output: &str) -> Option<(&str, SystemRoute)> {
    let mut lines = output.lines().filter(|line| !line.trim().is_empty());
    let mut fields = lines.next()?.split_whitespace();
    let prefix = fields.next()?;
    let fields: Vec<_> = fields.collect();
    if lines.any(|line| line.trim() != "cache")
        || fields.iter().any(|token| {
            matches!(
                *token,
                "nexthop"
                    | "nhid"
                    | "linkdown"
                    | "dead"
                    | "unreachable"
                    | "prohibit"
                    | "blackhole"
                    | "local"
                    | "broadcast"
                    | "multicast"
                    | "throw"
                    | "encap"
            )
        })
    {
        return None;
    }
    fn value<'a>(fields: &[&'a str], key: &str) -> Option<Option<&'a str>> {
        let mut rows = fields.iter().enumerate().filter(|(_, v)| **v == key);
        let first = match rows.next() {
            Some((index, _)) => Some(*fields.get(index + 1)?),
            None => None,
        };
        rows.next().is_none().then_some(first)
    }
    let interface = value(&fields, "dev")??;
    let gateway = value(&fields, "via")?
        .map(str::parse::<Ipv4Addr>)
        .transpose()
        .ok()?;
    if !valid_interface(interface)
        || gateway.is_some_and(|g| {
            g.is_unspecified() || g.is_loopback() || g.is_multicast() || g.is_broadcast()
        })
    {
        return None;
    }
    Some((
        prefix,
        SystemRoute {
            interface: interface.into(),
            gateway,
        },
    ))
}

fn fib_route(output: &str) -> Option<(Prefix, SystemRoute)> {
    let (prefix, route) = route_fields(output)?;
    let prefix = match prefix {
        "default" | "0.0.0.0/0" => Prefix::Default,
        "0.0.0.0/1" => Prefix::LowerHalf,
        "128.0.0.0/1" => Prefix::UpperHalf,
        _ => return None,
    };
    Some((prefix, route))
}

fn connected_route(output: &str, target: Ipv4Addr) -> Option<SystemRoute> {
    let (destination, route) = route_fields(output)?;
    (destination.parse::<Ipv4Addr>().ok()? == target).then_some(route)
}

fn local_prefix(
    output: &str,
    target: Ipv4Addr,
    interface: &str,
    source: Option<Ipv4Addr>,
) -> Option<bool> {
    fn contains(cidr: &str, target: Ipv4Addr) -> Option<bool> {
        let (addr, prefix) = cidr.split_once('/')?;
        let addr = addr.parse::<Ipv4Addr>().ok()?;
        let prefix = prefix.parse::<u32>().ok()?;
        if prefix > 32 || prefix == 0 {
            return None;
        }
        let shift = 32 - prefix;
        Some(u32::from(addr) >> shift == u32::from(target) >> shift)
    }
    let mut selected = false;
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let name = fields.get(1)?.split('@').next()?;
        if fields.get(2) != Some(&"inet") {
            return None;
        }
        let cidr = *fields.get(3)?;
        let addr = cidr.split('/').next()?.parse::<Ipv4Addr>().ok()?;
        if name == interface && source.is_none_or(|value| value == addr) {
            selected = true;
        }
        if target == addr {
            return Some(true);
        }
        if fields.get(4) == Some(&"peer") {
            if contains(fields.get(5)?, target)? {
                return Some(true);
            }
        } else if contains(cidr, target)? {
            return Some(true);
        }
    }
    selected.then_some(false)
}

// Linux's iproute2 output on P2P links, e.g. OpenVPN tun/PPP, or WireGuard.
// A gateway-less Ethernet/bridge route is deliberately not internet default.
fn point_to_point(output: &str) -> bool {
    output.lines().count() == 1
        && (output
            .split(|c: char| c == ',' || c == '<' || c == '>')
            .any(|token| token == "POINTOPOINT")
            || output.split_whitespace().any(|token| token == "wireguard"))
}

#[cfg(target_os = "linux")]
pub(super) fn lookup(
    ip: Ipv4Addr,
    source: Option<Ipv4Addr>,
) -> Result<SystemRoute, super::Failure> {
    use super::Failure;
    fn read(args: &[&str]) -> Result<String, Failure> {
        // Ubuntu 24.04 uses /usr/sbin/ip; /sbin is usrmerged. No user PATH.
        let output = std::process::Command::new("/usr/sbin/ip")
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .map_err(|_| Failure::NoSystemRoute)?;
        if !output.status.success() || output.stdout.len() > 256 * 1024 {
            return Err(Failure::NoSystemRoute);
        }
        String::from_utf8(output.stdout).map_err(|_| Failure::NoSystemRoute)
    }
    if !super::wan::public_ipv4(ip) {
        return Err(Failure::Policy);
    }
    let target = ip.to_string();
    let source_text = source.map(|addr| addr.to_string());
    let query = |target: &str, fib: bool| {
        let mut args = vec!["-4", "route", "get"];
        if fib {
            args.push("fibmatch");
        }
        args.push(target);
        if let Some(source) = source_text.as_deref() {
            args.extend(["from", source]);
        }
        read(&args)
    };
    let (kind, route) = fib_route(&query(&target, true)?).ok_or(Failure::NoSystemRoute)?;
    if kind != Prefix::Default {
        // Accept split /1 VPN default only if its complementary half selects
        // the same interface and gateway. No arbitrary more-specific routes.
        let (probe, expected) = if kind == Prefix::LowerHalf {
            ("129.0.0.1", Prefix::UpperHalf)
        } else {
            ("1.0.0.1", Prefix::LowerHalf)
        };
        if fib_route(&query(probe, true)?)
            != Some((
                expected,
                SystemRoute {
                    interface: route.interface.clone(),
                    gateway: route.gateway,
                },
            ))
        {
            return Err(Failure::NoSystemRoute);
        }
    }
    if connected_route(&query(&target, false)?, ip).as_ref() != Some(&route) {
        return Err(Failure::NoSystemRoute);
    }
    if route.gateway.is_none()
        && !point_to_point(&read(&[
            "-o",
            "-d",
            "link",
            "show",
            "dev",
            &route.interface,
        ])?)
    {
        return Err(Failure::NoSystemRoute);
    }
    let addresses = read(&["-o", "-4", "addr", "show"])?;
    if local_prefix(&addresses, ip, &route.interface, source).ok_or(Failure::NoSystemRoute)?
        || route.gateway == Some(ip)
    {
        return Err(Failure::Policy);
    }
    Ok(route)
}

#[cfg(target_os = "linux")]
pub(super) fn connect(
    target: std::net::SocketAddr,
    route: &SystemRoute,
) -> Result<std::net::TcpStream, super::Failure> {
    use super::{CONNECT_TIMEOUT, Failure};
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|_| Failure::Connect)?;
    // No unbound fallback: if the VPN or interface vanished, refuse.
    socket
        .bind_device(Some(route.interface.as_bytes()))
        .map_err(|_| Failure::NoSystemRoute)?;
    socket
        .connect_timeout(&target.into(), CONNECT_TIMEOUT)
        .map_err(|_| Failure::Connect)?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_tunnel_and_policy_default_not_arbitrary_specific_routes() {
        let vpn = "default dev wg0 table 51820 scope link";
        assert_eq!(fib_route(vpn).unwrap().0, Prefix::Default);
        assert_eq!(
            fib_route("0.0.0.0/1 dev tun0").unwrap().0,
            Prefix::LowerHalf
        );
        assert_eq!(
            fib_route("128.0.0.0/1 via 10.8.0.1 dev tun0").unwrap().0,
            Prefix::UpperHalf
        );
        assert_eq!(
            fib_route("default via 192.168.0.1 dev enp2s0 proto dhcp metric 100")
                .unwrap()
                .1
                .interface,
            "enp2s0"
        );
        for bad in [
            "local 8.8.8.8 dev lo",
            "8.8.8.0/24 dev enp2s0",
            "unreachable default",
            "default dev lo",
            "default dev wg0 linkdown",
            "default dev wg0 nhid 1",
            "default dev wg0 dev eth0",
            "default dev wg0 via",
            "default dev if!evil",
        ] {
            assert!(fib_route(bad).is_none(), "{bad}");
        }
        assert!(
            connected_route(
                "8.8.8.8 dev wg0 table 51820 src 10.10.0.2 uid 1000\n    cache",
                "8.8.8.8".parse().unwrap()
            )
            .is_some()
        );
        assert!(point_to_point(
            "3: tun0: <POINTOPOINT,MULTICAST,UP> mtu 1500"
        ));
        assert!(point_to_point("7: wg0: <POINTOPOINT,NOARP,UP> wireguard"));
        assert!(!point_to_point(
            "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500"
        ));
    }

    #[test]
    fn rejects_all_local_prefixes_and_tunnel_peer_and_wrong_source() {
        let addresses = "1: lo    inet 127.0.0.1/8 scope host lo\n2: enp2s0    inet 9.1.1.2/24 brd 9.1.1.255 scope global enp2s0\n3: tun0    inet 10.8.0.2 peer 8.8.8.8/32 scope global tun0";
        let check = |target: &str, source: Option<&str>| {
            local_prefix(
                addresses,
                target.parse().unwrap(),
                "tun0",
                source.map(|v| v.parse().unwrap()),
            )
        };
        assert_eq!(check("8.8.8.8", None), Some(true));
        assert_eq!(check("9.1.1.90", None), Some(true));
        assert_eq!(check("1.1.1.1", Some("9.1.1.2")), None);
        assert_eq!(check("1.1.1.1", Some("10.8.0.2")), Some(false));
        assert_eq!(check("127.0.0.1", None), Some(true));
        assert_eq!(
            local_prefix("", "1.1.1.1".parse().unwrap(), "tun0", None),
            None
        );
    }
}
