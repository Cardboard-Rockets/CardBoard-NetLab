//! Common PC prompt syntax and read-only virtual routing information.
use crate::{Endpoint, Locale, NodeId, Workspace};
use netlab_topology::{HostIpv4, LinkState, routing::Network};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Family {
    Any,
    V4,
    V6,
}

pub(super) struct Trace<'a> {
    pub target: &'a str,
    pub family: Family,
    pub max_hops: u8,
}
fn set_family(family: &mut Family, value: Family) -> Option<()> {
    if *family != Family::Any && *family != value {
        return None;
    }
    *family = value;
    Some(())
}
pub(super) fn trace<'a>(args: &[&'a str]) -> Option<Trace<'a>> {
    let mut iter = args.iter().copied();
    let mut target = None;
    let mut family = Family::Any;
    let mut max_hops = 30;
    let mut limit_seen = false;
    while let Some(arg) = iter.next() {
        match arg {
            "-4" => set_family(&mut family, Family::V4)?,
            "-6" => set_family(&mut family, Family::V6)?,
            "-d" => {} // All responses already use numerical addresses, not host DNS.
            "-h" | "-m" if !limit_seen => {
                max_hops = iter.next()?.parse().ok().filter(|h| matches!(h, 1..=30))?;
                limit_seen = true;
            }
            token if !token.starts_with('-') && target.is_none() => target = Some(token),
            _ => return None,
        }
    }
    Some(Trace {
        target: target?,
        family,
        max_hops,
    })
}
pub(super) struct Ping<'a> {
    pub target: &'a str,
    pub family: Family,
    pub count: usize,
    pub size: Option<usize>,
}
pub(super) fn ping<'a>(args: &[&'a str]) -> Option<Ping<'a>> {
    let mut iter = args.iter().copied();
    let mut family = Family::Any;
    let mut target = None;
    let mut count = None;
    let mut size = None;
    while let Some(arg) = iter.next() {
        match arg {
            "-4" => set_family(&mut family, Family::V4)?,
            "-6" => set_family(&mut family, Family::V6)?,
            "-n" | "-c" if count.is_none() => {
                count = Some(
                    iter.next()?
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=20).contains(n))?,
                )
            }
            "-l" if size.is_none() => {
                size = Some(
                    iter.next()?
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n <= netlab_packet_core::ipv6::MAX_ECHO_DATA)?,
                )
            }
            value if !value.starts_with('-') && target.is_none() => target = Some(value),
            _ => return None,
        }
    }
    let target = target?;
    if family == Family::Any && target.contains(':') {
        family = Family::V6;
    }
    // Packet-size controls must not pretend existing fixed-size IPv4 paths
    // used the requested length. IPv6 engine accepts the explicit size.
    if size.is_some() && family != Family::V6 {
        return None;
    }
    Some(Ping {
        target,
        family,
        count: count.unwrap_or(4),
        size,
    })
}
pub(super) fn mac_text([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}-{b:02x}-{c:02x}-{d:02x}-{e:02x}-{f:02x}")
}
pub(super) fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0))
}
pub(super) fn route_table(
    ws: &Workspace,
    id: NodeId,
    family: Option<&str>,
    locale: Locale,
) -> Vec<String> {
    let tr = |en, ru| super::word(locale, en, ru);
    let mut rows = Vec::new();
    let project = &ws.topology;
    let end = Endpoint { node: id, port: 0 };
    if family != Some("-6") {
        rows.push(tr("IPv4 routing table", "Таблица маршрутов IPv4").into());
        let lease = ws.dhcp_address(id);
        let mut address = lease
            .and_then(|lease| HostIpv4::new(lease.lease.address, lease.prefix).ok())
            .or_else(|| project.host_ipv4(id, false));
        let mut gateway = lease
            .and_then(|lease| lease.router)
            .or_else(|| project.host_gateway(id, false));
        let mut label = tr("Ethernet", "Ethernet");
        let mut active = project.link_state(end) == Some(LinkState::Up);
        if project.wireless_client_available(id)
            && ws.wireless.access_point(project, id).is_some()
            && let Ok(cell) = ws.wireless.routed_cell(&ws.leased_project(), id)
        {
            address = cell.project().host_ipv4(id, false);
            gateway = cell.project().host_gateway(id, false);
            active = true;
            label = "Wi-Fi";
        }
        if let Some(ip) = address
            && let Some(net) = Network::containing(ip.address(), ip.prefix())
        {
            let status = if active {
                ""
            } else {
                tr(" (inactive link)", " (канал неактивен)")
            };
            rows.push(format!(
                "{}/{} via {} {label}: {}{status}",
                net.address(),
                net.prefix(),
                tr("On-link", "Локальная сеть"),
                ip.address()
            ));
            if let Some(gateway) = gateway {
                rows.push(format!("0.0.0.0/0 via {gateway} {label}{status}"));
            }
        } else {
            rows.push(
                tr(
                    "No IPv4 address or lease configured.",
                    "Нет настроенного IPv4-адреса или аренды.",
                )
                .into(),
            );
        }
    }
    if family != Some("-4") {
        rows.push(tr("IPv6 routing table", "Таблица маршрутов IPv6").into());
        let mut count = 0;
        for (port, addr) in project.active_ipv6_addresses(id) {
            let network = addr.network();
            rows.push(format!(
                "{}/{} via {} Ethernet: {}",
                network.address(),
                network.prefix(),
                tr("On-link", "Локальная сеть"),
                addr.address()
            ));
            let _ = port;
            count += 1;
        }
        if let Some((learned, now)) = ws.ipv6_host.active(end) {
            for net in learned.on_link_at(now) {
                rows.push(format!(
                    "{}/{} via {} Ethernet (SLAAC)",
                    net.address(),
                    net.prefix(),
                    tr("On-link", "Локальная сеть")
                ));
                count += 1;
            }
        }
        let default = project
            .ipv6_gateway(id, false)
            .map(|g| g.next_hop)
            .or_else(|| {
                ws.ipv6_host
                    .active(end)
                    .and_then(|(learned, now)| learned.default_router_at(now))
            });
        if let Some(gateway) = default {
            let status = if project.link_state(end) == Some(LinkState::Up) {
                ""
            } else {
                tr(" (inactive link)", " (канал неактивен)")
            };
            rows.push(format!("::/0 via {gateway} Ethernet{status}"));
            count += 1;
        }
        if count == 0 {
            rows.push(tr("No active IPv6 route.", "Нет активного маршрута IPv6.").into());
        }
    }
    rows
}
