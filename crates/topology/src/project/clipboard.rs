//! Internal, typed selection snapshot. No serialization or host clipboard access:
//! copied configuration can contain passwords and virtual files.
use super::{DeviceConfig, Error, PortConfig, Project};
use crate::{Applied, Command, Link, Node, NodeId, Position};
use std::collections::{BTreeMap, BTreeSet};

/// Owned, detached schematic fragment. Only selected persisted devices and
/// their internal cables are captured; live leases, sessions and learning
/// state never enter it. Deliberately not Debug or Serialize.
pub struct SchematicClipboard {
    nodes: Vec<(NodeId, Node, Option<DeviceConfig>)>,
    links: Vec<(Link, Option<Position>)>,
}

impl SchematicClipboard {
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The full device footprint plus manual cable bend points determines the
    /// center, not the top-left device or the order of selection.
    fn delta(&self, center: Position, tile: (u16, u16)) -> Result<(i64, i64), Error> {
        let first = self.nodes.first().ok_or(Error::UnknownNode)?.1.position;
        let (mut min_x, mut min_y, mut max_x, mut max_y) = (
            i64::from(first.x),
            i64::from(first.y),
            i64::from(first.x) + i64::from(tile.0),
            i64::from(first.y) + i64::from(tile.1),
        );
        let mut include = |position: Position, extent: (u16, u16)| {
            let x = i64::from(position.x);
            let y = i64::from(position.y);
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x + i64::from(extent.0));
            max_y = max_y.max(y + i64::from(extent.1));
        };
        for (_, node, _) in &self.nodes {
            include(node.position, tile);
        }
        for (_, bend) in &self.links {
            if let Some(point) = bend {
                include(*point, (0, 0));
            }
        }
        Ok((
            i64::from(center.x) - (min_x + max_x).div_euclid(2),
            i64::from(center.y) - (min_y + max_y).div_euclid(2),
        ))
    }
}

fn shifted(position: Position, (dx, dy): (i64, i64)) -> Result<Position, Error> {
    Ok(Position {
        x: i32::try_from(i64::from(position.x) + dx).map_err(|_| Error::InvalidSnapshot)?,
        y: i32::try_from(i64::from(position.y) + dy).map_err(|_| Error::InvalidSnapshot)?,
    })
}

fn unique_name(original: &str, names: &mut BTreeSet<String>) -> Result<String, Error> {
    if names.insert(original.to_owned()) {
        return Ok(original.to_owned());
    }
    for index in 2..=(crate::MAX_NODES + 2) {
        let suffix = format!(" ({index})");
        let prefix: String = original.chars().take(64 - suffix.chars().count()).collect();
        let name = format!("{}{suffix}", prefix.trim_end());
        if names.insert(name.clone()) {
            return Ok(name);
        }
    }
    Err(Error::IdExhausted)
}

/// Configuration references are keyed by local interface index or IP address;
/// retain those exact values. The one identity-bearing persisted reference is
/// a client/secure MAC. Remap references to copied devices, leaving external
/// addresses unmodified. Duplicate reservations fail validation atomically.
fn remap_mac_references(
    ports: &mut PortConfig,
    macs: &BTreeMap<[u8; 6], [u8; 6]>,
) -> Result<(), Error> {
    let remap = |mac| macs.get(&mac).copied().unwrap_or(mac);
    for pool in ports.dhcp_pools.values_mut() {
        let reservations: Vec<_> = pool
            .reservations()
            .iter()
            .map(|r| crate::dhcp::Reservation {
                client_mac: remap(r.client_mac),
                address: r.address,
            })
            .collect();
        *pool = pool
            .clone()
            .with_reservations(&reservations)
            .map_err(|_| Error::InvalidSnapshot)?;
    }
    if let Some(router) = &mut ports.router_dhcp {
        let names: Vec<_> = router.pools().map(|(name, _)| name.to_owned()).collect();
        for name in names {
            let reservations: Vec<_> = router
                .reservations(&name)
                .unwrap_or_default()
                .iter()
                .map(|r| crate::dhcp::Reservation {
                    client_mac: remap(r.client_mac),
                    address: r.address,
                })
                .collect();
            router
                .set_reservations(&name, &reservations)
                .map_err(|_| Error::InvalidSnapshot)?;
        }
    }
    if let Some(security) = &mut ports.port_security {
        let entries: Vec<_> = security
            .ports()
            .map(|(port, policy)| (port, policy.clone()))
            .collect();
        for (port, policy) in entries {
            let addresses: Vec<_> = policy
                .addresses()
                .iter()
                .map(|&mac| remap(mac))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let policy =
                crate::port_security::Port::new(policy.maximum(), policy.violation(), addresses)
                    .map_err(|_| Error::InvalidSnapshot)?;
            security.set_port(port, Some(policy));
        }
    }
    Ok(())
}

impl Project {
    pub fn copy_schematic(&self, selected: &BTreeSet<NodeId>) -> Result<SchematicClipboard, Error> {
        if selected.is_empty() {
            return Err(Error::UnknownNode);
        }
        let nodes = selected
            .iter()
            .map(|&id| {
                Ok((
                    id,
                    self.node(id).ok_or(Error::UnknownNode)?.clone(),
                    self.configs.get(&id).cloned(),
                ))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let links = self
            .links()
            .filter(|(_, cable)| cable.ends.iter().all(|end| selected.contains(&end.node)))
            .map(|(id, cable)| (*cable, self.cable_bend(id)))
            .collect();
        Ok(SchematicClipboard { nodes, links })
    }

    /// All allocations, configurations, storage limits and link geometry are
    /// checked on a candidate before publishing any change to the project.
    pub fn paste_schematic(
        &mut self,
        clipboard: &SchematicClipboard,
        center: Position,
        tile: (u16, u16),
    ) -> Result<BTreeMap<NodeId, NodeId>, Error> {
        let delta = clipboard.delta(center, tile)?;
        let mut candidate = self.clone();
        let mut names: BTreeSet<_> = candidate
            .nodes()
            .map(|(_, node)| node.name.clone())
            .collect();
        let mut ids = BTreeMap::new();
        let mut macs = BTreeMap::new();

        for (old, node, _) in &clipboard.nodes {
            let name = unique_name(&node.name, &mut names)?;
            let position = shifted(node.position, delta)?;
            let command = match (node.model, node.custom_layout) {
                (_, Some(layout)) => Command::AddCustom {
                    profile: node.profile,
                    layout,
                    name,
                    position,
                },
                (Some(model), None) => Command::AddModel {
                    model,
                    name,
                    position,
                },
                (None, None) => Command::Add {
                    profile: node.profile,
                    name,
                    position,
                },
            };
            let Applied::NodeAdded(id) = candidate.apply(command)? else {
                return Err(Error::InvalidSnapshot);
            };
            if !crate::nim_modules_empty(&node.modules) {
                candidate
                    .topology
                    .nodes
                    .get_mut(&id)
                    .ok_or(Error::UnknownNode)?
                    .modules = node.modules;
            }
            let old_mac = crate::virtual_mac_address(*old).ok_or(Error::InvalidSnapshot)?;
            let new_mac = crate::virtual_mac_address(id).ok_or(Error::IdExhausted)?;
            macs.insert(old_mac, new_mac);
            ids.insert(*old, id);
        }

        for (old, _, config) in &clipboard.nodes {
            let id = ids[old];
            if let Some(mut config) = config.clone() {
                remap_mac_references(&mut config.running, &macs)?;
                remap_mac_references(&mut config.startup, &macs)?;
                candidate.configs.insert(id, config);
                candidate.prune(id);
            } else {
                // AddModel can initialize a wireless client. An explicitly
                // disabled copied client must remain exactly disabled.
                candidate.configs.remove(&id);
            }
        }

        for (link, bend) in &clipboard.links {
            let [mut a, mut b] = link.ends;
            a.node = ids[&a.node];
            b.node = ids[&b.node];
            let Applied::LinkAdded(id) = candidate.apply(Command::Connect {
                a,
                b,
                cable: Some(link.medium),
            })?
            else {
                return Err(Error::InvalidSnapshot);
            };
            if !link.copper_wiring.is_auto() {
                candidate.apply(Command::SetCopperWiring {
                    link: id,
                    wiring: link.copper_wiring,
                })?;
            }
            if !link.copper_effects.is_disabled() {
                candidate.apply(Command::SetLinkEffects {
                    link: id,
                    effects: link.copper_effects,
                })?;
            }
            if let Some(position) = bend {
                candidate.apply(Command::SetCableBend {
                    link: id,
                    bend: Some(shifted(*position, delta)?),
                })?;
            }
        }

        // Replay the same validation used by CNL restore, including all
        // project-wide HTTP/FTP/TFTP/VFS storage quotas and port constraints.
        let configuration = candidate.configuration_snapshot();
        *self = candidate.with_configuration(configuration)?;
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CopperWiring, Endpoint, EquipmentModel, HostIpv4, LinkEffects, NimModule, NimSlot, Profile,
        dhcp::Reservation,
        dhcp_router::{RouterDhcp, RouterSubnet},
        port_security::{Config, Port, Violation},
        vfs, virtual_mac_address, voip,
    };
    use std::net::Ipv4Addr;

    fn ip(value: &str) -> Ipv4Addr {
        value.parse().unwrap()
    }
    fn add(
        project: &mut Project,
        profile: Profile,
        model: Option<EquipmentModel>,
        name: &str,
        x: i32,
        y: i32,
    ) -> NodeId {
        let position = Position { x, y };
        let command = if let Some(model) = model {
            Command::AddModel {
                model,
                name: name.into(),
                position,
            }
        } else {
            Command::Add {
                profile,
                name: name.into(),
                position,
            }
        };
        let Applied::NodeAdded(id) = project.apply(command).unwrap() else {
            panic!("node")
        };
        id
    }
    fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }
    fn connect(project: &mut Project, a: Endpoint, b: Endpoint) -> crate::LinkId {
        let Applied::LinkAdded(id) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            panic!("link")
        };
        id
    }

    #[test]
    fn copied_configuration_identity_links_and_geometry_survive_detached_paste() {
        let mut p = Project::default();
        let router = add(
            &mut p,
            Profile::Router,
            Some(EquipmentModel::Router4331),
            "Core router",
            -100,
            40,
        );
        let switch = add(
            &mut p,
            Profile::Switch,
            Some(EquipmentModel::Switch2960),
            "LAN switch",
            80,
            40,
        );
        let pc = add(&mut p, Profile::Computer, None, "PC A", 260, 20);
        let phone = add(
            &mut p,
            Profile::Computer,
            Some(EquipmentModel::IpPhone),
            "Phone",
            260,
            140,
        );
        let laptop = add(
            &mut p,
            Profile::Computer,
            Some(EquipmentModel::Laptop),
            "Laptop",
            -80,
            180,
        );
        let external = add(&mut p, Profile::Server, None, "Outside", 500, 300);

        p.set_power(router, false).unwrap();
        p.set_nim_module(router, NimSlot::One, Some(NimModule::Serial2T))
            .unwrap();
        p.set_power(router, true).unwrap();
        p.set_running_interface_ipv4(
            end(router, 0),
            Some(HostIpv4::new(ip("192.168.10.1"), 24).unwrap()),
        )
        .unwrap();
        p.set_running_port(end(router, 0), true).unwrap();
        p.set_running_host_ipv4(pc, Some(HostIpv4::new(ip("192.168.10.20"), 24).unwrap()))
            .unwrap();
        p.set_running_host_gateway(pc, Some(ip("192.168.10.1")))
            .unwrap();
        p.set_phone_power_source(phone, voip::PowerSource::PoeOnly)
            .unwrap();

        let mac = virtual_mac_address(pc).unwrap();
        let external_mac = virtual_mac_address(external).unwrap();
        let mut dhcp = RouterDhcp::default();
        dhcp.set_pool(
            "LAN",
            RouterSubnet {
                network: ip("192.168.10.0"),
                prefix: 24,
                gateway: Some(ip("192.168.10.1")),
                dns: None,
                tftp_server: None,
            },
        )
        .unwrap();
        dhcp.set_reservations(
            "LAN",
            &[
                Reservation {
                    client_mac: mac,
                    address: ip("192.168.10.20"),
                },
                Reservation {
                    client_mac: external_mac,
                    address: ip("192.168.10.21"),
                },
            ],
        )
        .unwrap();
        p.set_running_router_dhcp(router, dhcp).unwrap();
        let mut security = Config::default();
        security.set_port(
            1,
            Some(Port::new(2, Violation::Restrict, vec![mac, external_mac]).unwrap()),
        );
        p.set_running_port_security(switch, security).unwrap();
        for id in [router, switch, pc] {
            p.copy_running_to_startup(id).unwrap();
        }
        let filename = vfs::FileName::parse("lab.txt").unwrap();
        p.write_device_file(
            pc,
            vfs::Role::Editor,
            filename,
            vfs::Write::Create,
            b"private file".to_vec(),
        )
        .unwrap();

        let bent = connect(&mut p, end(router, 0), end(switch, 0));
        p.apply(Command::SetCopperWiring {
            link: bent,
            wiring: CopperWiring::StraightThrough,
        })
        .unwrap();
        p.apply(Command::SetLinkEffects {
            link: bent,
            effects: LinkEffects {
                delay_ms: 15,
                ..LinkEffects::default()
            },
        })
        .unwrap();
        p.apply(Command::SetCableBend {
            link: bent,
            bend: Some(Position { x: 10, y: -70 }),
        })
        .unwrap();
        connect(&mut p, end(pc, 0), end(switch, 1));
        connect(&mut p, end(phone, 0), end(switch, 2));
        connect(&mut p, end(external, 0), end(switch, 3));

        let selected = BTreeSet::from([router, switch, pc, phone, laptop]);
        let clipboard = p.copy_schematic(&selected).unwrap();
        assert_eq!(clipboard.len(), 5);
        let source = p.clone();
        let origin = Position { x: 400, y: 120 };
        let delta = clipboard.delta(origin, (122, 70)).unwrap();
        let ids = p.paste_schematic(&clipboard, origin, (122, 70)).unwrap();
        assert_eq!(p.nodes().count(), source.nodes().count() + 5);
        assert_eq!(p.links().count(), source.links().count() + 3);
        for id in selected {
            let new = ids[&id];
            assert_ne!(new, id);
            assert_ne!(virtual_mac_address(new), virtual_mac_address(id));
            assert_ne!(p.node(new).unwrap().name, p.node(id).unwrap().name);
            assert_eq!(
                p.node(new).unwrap().position,
                shifted(source.node(id).unwrap().position, delta).unwrap()
            );
            assert_eq!(p.node(new).unwrap().model, source.node(id).unwrap().model);
        }
        assert_eq!(
            p.node(ids[&router]).unwrap().modules,
            source.node(router).unwrap().modules
        );
        assert_eq!(p.host_ipv4(ids[&pc], false), source.host_ipv4(pc, false));
        assert_eq!(p.host_ipv4(ids[&pc], true), source.host_ipv4(pc, true));
        assert_eq!(
            p.wireless(ids[&laptop], false),
            source.wireless(laptop, false)
        );
        assert_eq!(
            p.phone_power_source(ids[&phone]),
            source.phone_power_source(phone)
        );
        assert_eq!(
            p.read_device_file(ids[&pc], vfs::Role::Reader, filename)
                .unwrap(),
            b"private file"
        );
        let new_mac = virtual_mac_address(ids[&pc]).unwrap();
        for startup in [false, true] {
            let entries = p
                .router_dhcp(ids[&router], startup)
                .unwrap()
                .reservations("LAN")
                .unwrap();
            assert!(
                entries
                    .iter()
                    .any(|r| r.client_mac == new_mac && r.address == ip("192.168.10.20"))
            );
            assert!(entries.iter().any(|r| r.client_mac == external_mac));
            let allow = p
                .port_security(ids[&switch], startup)
                .unwrap()
                .port(1)
                .unwrap()
                .addresses();
            assert_eq!(allow, &BTreeSet::from([new_mac, external_mac]));
        }
        let (new_bend, link) = p.link_at(end(ids[&router], 0)).unwrap();
        assert_eq!(link.copper_wiring, CopperWiring::StraightThrough);
        assert_eq!(link.copper_effects.delay_ms, 15);
        assert_eq!(
            p.cable_bend(new_bend),
            Some(shifted(source.cable_bend(bent).unwrap(), delta).unwrap())
        );
        assert!(
            p.is_port_free(end(ids[&switch], 3)),
            "external crossing cable must not clone"
        );
        assert_eq!(
            p.router_dhcp(router, false),
            source.router_dhcp(router, false)
        );
        assert_eq!(
            p.port_security(switch, false),
            source.port_security(switch, false)
        );

        // Clipboard survives source deletion and pastes across a different
        // project without requiring any original node to exist.
        let mut destination = Project::default();
        let pasted = destination
            .paste_schematic(&clipboard, origin, (122, 70))
            .unwrap();
        assert_eq!(destination.nodes().count(), 5);
        assert_eq!(destination.links().count(), 3);
        assert_eq!(
            destination.node(pasted[&router]).unwrap().name,
            "Core router"
        );
        assert_eq!(
            destination.host_ipv4(pasted[&pc], false),
            source.host_ipv4(pc, false)
        );
    }

    #[test]
    fn invalid_group_extent_is_atomic_and_disabled_mobile_stays_disabled() {
        let mut p = Project::default();
        let laptop = add(
            &mut p,
            Profile::Computer,
            Some(EquipmentModel::Laptop),
            "Laptop",
            0,
            0,
        );
        let pc = add(&mut p, Profile::Computer, None, "PC", 500, 500);
        p.set_running_wireless(laptop, None).unwrap();
        p.set_running_dhcp_client(laptop, false).unwrap();
        let clipboard = p.copy_schematic(&BTreeSet::from([laptop, pc])).unwrap();
        let before = p.clone();
        assert!(
            p.paste_schematic(
                &clipboard,
                Position {
                    x: i32::MAX,
                    y: i32::MAX
                },
                (122, 70)
            )
            .is_err()
        );
        assert_eq!(p, before);
        let ids = p
            .paste_schematic(&clipboard, Position { x: 10, y: -40 }, (122, 70))
            .unwrap();
        assert_eq!(p.wireless(ids[&laptop], false), None);
        assert!(!p.dhcp_client(ids[&laptop], false));
    }
}
