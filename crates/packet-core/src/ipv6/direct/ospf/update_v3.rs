//! Finite direct exchange of virtual OSPFv3 Router and Intra-Area Prefix LSAs.
use super::relay::{Cursors, send};
use super::{
    Address, DirectError, Endpoint, Exchange, ExchangeKind, NetworkPrefix, Session, Tick, V6_GROUP,
    Version, Wire, interface_id, mac, read_v6, senders, v6_packet,
};
use crate::ipv6::direct::transport::Family;
use crate::ospf::lsa_v3::{self, Link, Prefix, PrefixLsa, Stamp, Update};
use netlab_topology::NodeId;
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V3UpdateReceipt {
    pub from: Endpoint,
    pub at: Endpoint,
    /// Relative arrival in this observation round, not the session's time.
    pub arrived: Tick,
    pub update: Update,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct V3UpdateExchange {
    pub receipts: Vec<V3UpdateReceipt>,
    pub exchanges: Vec<Exchange>,
}

impl Session {
    /// Observe one isolated round after mutual Hellos. No relaying or RIB update.
    pub fn exchange_local_v3_updates(&self) -> Result<V3UpdateExchange, DirectError> {
        self.exchange_v3(lsa_v3::INITIAL_SEQUENCE, &mut BTreeMap::new(), None)
    }

    pub(super) fn exchange_v3(
        &self,
        sequence: i32,
        loss: &mut BTreeMap<Endpoint, u64>,
        mut cursors: Option<&mut Cursors>,
    ) -> Result<V3UpdateExchange, DirectError> {
        if self.version != Version::V3 {
            return Err(DirectError::UnsupportedEndpoint);
        }
        let mut active = senders(&self.project, Version::V3)?;
        active.retain(|&at, _| self.mutually_two_way(at));
        if active.is_empty() {
            return Ok(V3UpdateExchange::default());
        }
        let kind = ExchangeKind::Ospfv3Update;
        let mut wire = Wire::for_family(&self.project, Family::Ipv6)?;
        let mut state = loss.clone();
        wire.swap_loss_state(&mut state);

        let mut origins = BTreeMap::new();
        for (&at, &sender) in &active {
            let Address::V6(source) = sender.address else {
                continue;
            };
            let update = match origins.entry((at.node, sender.area)) {
                Entry::Occupied(value) => value.into_mut(),
                Entry::Vacant(slot) => slot.insert(
                    self.local_v3_update(at.node, sender.area, sequence)
                        .ok_or(DirectError::Frame)?,
                ),
            };
            // Encoding depends on interface source; cache advertisements, not packets.
            let payload = lsa_v3::encode(update, source).map_err(|_| DirectError::Frame)?;
            send(&mut wire, at, V6_GROUP, kind, &v6_packet(source, &payload))?;
            if let Some(cursors) = cursors.as_deref_mut() {
                let peer = self.project.ospf_router_id(sender.peer.node);
                if let Some(update) = cursors.v3(self.observed_database(), at, sender, peer) {
                    let bytes = lsa_v3::encode(&update, source).map_err(|_| DirectError::Frame)?;
                    send(&mut wire, at, V6_GROUP, kind, &v6_packet(source, &bytes))?;
                }
            }
        }
        let mut receipts = Vec::new();
        while let Some(delivered) = wire.next_receiver(true)? {
            let at = delivered.at;
            let Some(local) = active.get(&at) else {
                continue;
            };
            let from = local.peer;
            let Some(remote) = active.get(&from) else {
                continue;
            };
            if delivered.kind != kind
                || delivered.header.to != V6_GROUP
                || delivered.header.from != mac(from)?
                || local.area != remote.area
            {
                continue;
            }
            let (Address::V6(local_ip), Address::V6(remote_ip)) = (local.address, remote.address)
            else {
                continue;
            };
            let Some(update) = read_v6(local_ip, remote_ip, &delivered.payload)
                .and_then(|bytes| lsa_v3::decode(bytes, remote_ip).ok())
            else {
                continue;
            };
            if update.sender != remote.router
                || update.router == local.router
                || (cursors.is_none() && update.router != remote.router)
                || update.area != local.area
            {
                continue;
            }
            receipts.push(V3UpdateReceipt {
                at,
                from,
                arrived: wire.now(),
                update,
            });
        }
        wire.swap_loss_state(&mut state);
        *loss = state;
        Ok(V3UpdateExchange {
            receipts,
            exchanges: wire.exchanges,
        })
    }

    fn local_v3_update(&self, router: NodeId, area: u32, sequence: i32) -> Option<Update> {
        let own = self.advertisement(router, area)?;
        let stamp = Stamp { age: 0, sequence };
        let mut links = Vec::new();
        for link in &own.links {
            links.push(Link {
                local_interface: interface_id(link.from),
                neighbor_interface: interface_id(link.to),
                neighbor: self.project.ospf_router_id(link.to.node)?,
                cost: link.cost,
            });
        }
        let mut merged = BTreeMap::new();
        for stub in &own.prefixes {
            if let NetworkPrefix::V6(network) = stub.prefix {
                let cost = stub.cost.get();
                merged
                    .entry((network.address(), network.prefix()))
                    .and_modify(|p: &mut Prefix| p.cost = p.cost.min(cost))
                    .or_insert(Prefix { network, cost });
            }
        }
        Some(Update {
            sender: own.router_id,
            area,
            router: own.router_id,
            stamp,
            links,
            prefixes: (!merged.is_empty()).then(|| PrefixLsa {
                stamp,
                prefixes: merged.into_values().collect(),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_simulation_core::MICROS_PER_TICK;
    use netlab_topology::{Command, LinkEffects, ipv6::Network};
    const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

    #[test]
    fn router_update_runs_after_mutual_hello_over_real_virtual_frames() {
        let (mut project, a, b, link) = super::super::tests::pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut live = Session::new(&project, Version::V3).unwrap();
        assert_eq!(
            live.exchange_local_v3_updates().unwrap(),
            V3UpdateExchange::default()
        );
        live.advance(Tick(SECOND)).unwrap();
        assert_eq!(
            live.exchange_local_v3_updates().unwrap(),
            V3UpdateExchange::default()
        );
        live.advance(Tick(11 * SECOND)).unwrap();
        let result = live.exchange_local_v3_updates().unwrap();
        assert_eq!(result.receipts.len(), 2);
        for (from, to) in [(a, b), (b, a)] {
            let frame = result
                .exchanges
                .iter()
                .find(|frame| frame.from == from)
                .unwrap();
            let receipt = result
                .receipts
                .iter()
                .find(|receipt| receipt.from == from)
                .unwrap();
            assert_eq!(frame.to, to);
            assert_eq!(frame.wire_bytes, 118);
            assert_eq!(
                (receipt.at, receipt.arrived, receipt.update.area),
                (to, frame.arrived, 7)
            );
            assert_eq!(
                receipt.update.router,
                project.ospf_router_id(from.node).unwrap()
            );
            assert_eq!(receipt.update.prefixes, None);
            assert_eq!(
                receipt.update.links,
                vec![Link {
                    neighbor: project.ospf_router_id(to.node).unwrap(),
                    local_interface: interface_id(from),
                    neighbor_interface: interface_id(to),
                    cost: 10.try_into().unwrap(),
                }]
            );
            assert!((frame.arrived.0 - frame.sent.0) * MICROS_PER_TICK >= 50_000);
        }
        assert_eq!(live.now(), Tick(11 * SECOND));
        live.set_link_effects(
            link,
            LinkEffects {
                loss_per_mille: 500,
                seed: 2,
                ..LinkEffects::default()
            },
        )
        .unwrap();
        let one = live.exchange_local_v3_updates().unwrap();
        assert_eq!(one.receipts.len(), 1);
        assert_eq!(one.receipts[0].from, a);
        live.set_port(a, false).unwrap();
        assert_eq!(
            live.exchange_local_v3_updates().unwrap(),
            V3UpdateExchange::default()
        );
        assert_eq!(
            Session::new(&project, Version::V2)
                .unwrap()
                .exchange_local_v3_updates(),
            Err(DirectError::UnsupportedEndpoint)
        );
    }

    #[test]
    fn v3_prefixes_are_delivered_with_each_interface_source_and_area_scope() {
        let (project, _, _, c, _) = super::super::database::tests::lab();
        let mut live = Session::new(&project, Version::V3).unwrap();
        live.advance(Tick(11 * SECOND)).unwrap();
        let network = |text: &str| Network::new(text.parse().unwrap(), 64).unwrap();
        let result = live.exchange_local_v3_updates().unwrap();
        let rows: Vec<_> = result
            .receipts
            .iter()
            .filter(|row| row.from.node == c.node)
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            let prefixes = &row.update.prefixes.as_ref().unwrap().prefixes;
            assert!(prefixes.contains(&Prefix {
                network: network("2001:db8:5::"),
                cost: 5
            }));
            assert!(
                !prefixes
                    .iter()
                    .any(|entry| entry.network == network("2001:db8:6::"))
            );
            assert_eq!(row.update.links.len(), 2);
            assert!(row.update.links.iter().any(|link| {
                link.local_interface == interface_id(row.from)
                    && link.neighbor_interface == interface_id(row.at)
            }));
        }
    }
}
