//! Finite direct exchange of ordinary virtual OSPFv2 Router-LSAs.
use super::relay::{Cursors, send};
use super::{
    Address, DirectError, Endpoint, Exchange, ExchangeKind, NetworkPrefix, Session, Tick, V4_GROUP,
    Version, Wire, mac, read_v4, senders, v4_packet,
};
use crate::ipv6::direct::transport::Family;
use crate::ospf::lsa_v2::{self, Link, RouterLsa, Update};
use netlab_topology::NodeId;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V2UpdateReceipt {
    pub from: Endpoint,
    pub at: Endpoint,
    /// Relative arrival in this observation round, not the session's time.
    pub arrived: Tick,
    pub update: Update,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct V2UpdateExchange {
    pub receipts: Vec<V2UpdateReceipt>,
    pub exchanges: Vec<Exchange>,
}

impl Session {
    /// Observe one isolated round of local announcements after mutual Hellos.
    /// No relaying, route installation, or database acknowledgement occurs.
    pub fn exchange_local_v2_updates(&self) -> Result<V2UpdateExchange, DirectError> {
        self.exchange_v2(lsa_v2::INITIAL_SEQUENCE, &mut BTreeMap::new(), None)
    }

    pub(super) fn exchange_v2(
        &self,
        sequence: i32,
        loss: &mut BTreeMap<Endpoint, u64>,
        mut cursors: Option<&mut Cursors>,
    ) -> Result<V2UpdateExchange, DirectError> {
        if self.version != Version::V2 {
            return Err(DirectError::UnsupportedEndpoint);
        }
        let mut active = senders(&self.project, Version::V2)?;
        active.retain(|&at, _| self.mutually_two_way(at));
        if active.is_empty() {
            return Ok(V2UpdateExchange::default());
        }
        let kind = ExchangeKind::Ospfv2Update;
        let mut wire = Wire::for_family(&self.project, Family::Ipv4)?;
        let mut state = loss.clone();
        wire.swap_loss_state(&mut state);

        let mut origins = BTreeMap::new();
        for (&at, &sender) in &active {
            let Address::V4(source) = sender.address else {
                continue;
            };
            let key = (at.node, sender.area);
            let payload = match origins.entry(key) {
                std::collections::btree_map::Entry::Occupied(value) => value.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => slot.insert(
                    lsa_v2::encode(
                        &self
                            .local_update(at.node, sender.area, sequence)
                            .ok_or(DirectError::Frame)?,
                    )
                    .map_err(|_| DirectError::Frame)?,
                ),
            };
            send(&mut wire, at, V4_GROUP, kind, &v4_packet(source, payload))?;
            if let Some(cursors) = cursors.as_deref_mut() {
                let peer = self.project.ospf_router_id(sender.peer.node);
                if let Some(update) = cursors.v2(self.observed_database(), at, sender, peer) {
                    let bytes = lsa_v2::encode(&update).map_err(|_| DirectError::Frame)?;
                    send(&mut wire, at, V4_GROUP, kind, &v4_packet(source, &bytes))?;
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
                || delivered.header.to != V4_GROUP
                || delivered.header.from != mac(from)?
                || local.area != remote.area
            {
                continue;
            }
            let (Address::V4(local_ip), Address::V4(remote_ip)) = (local.address, remote.address)
            else {
                continue;
            };
            let Some(update) = read_v4(local_ip, remote_ip, &delivered.payload)
                .and_then(|bytes| lsa_v2::decode(bytes).ok())
            else {
                continue;
            };
            if update.sender != remote.router
                || update.lsa.router == local.router
                || (cursors.is_none() && update.lsa.router != remote.router)
                || update.area != local.area
            {
                continue;
            }
            receipts.push(V2UpdateReceipt {
                from,
                at,
                arrived: wire.now(),
                update,
            });
        }
        wire.swap_loss_state(&mut state);
        *loss = state;
        Ok(V2UpdateExchange {
            receipts,
            exchanges: wire.exchanges,
        })
    }

    fn local_update(&self, router: NodeId, area: u32, sequence: i32) -> Option<Update> {
        let own = self.advertisement(router, area)?;
        let mut links = Vec::new();
        for link in &own.links {
            links.push(Link::PointToPoint {
                neighbor: self.project.ospf_router_id(link.to.node)?,
                local: self.project.interface_ipv4(link.from, false)?.address(),
                cost: link.cost,
            });
        }
        // If a local prefix is present on more than one eligible interface,
        // advertise it once at the cheapest attachment cost.
        let mut stubs = BTreeMap::new();
        for stub in &own.prefixes {
            if let NetworkPrefix::V4(network) = stub.prefix {
                stubs
                    .entry(network)
                    .and_modify(|cost| *cost = stub.cost.min(*cost))
                    .or_insert(stub.cost);
            }
        }
        links.extend(
            stubs
                .into_iter()
                .map(|(network, cost)| Link::Stub { network, cost }),
        );
        Some(Update {
            sender: own.router_id,
            area,
            lsa: RouterLsa {
                router: own.router_id,
                age: 0,
                sequence,
                links,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_simulation_core::MICROS_PER_TICK;
    use netlab_topology::{Command, LinkEffects, routing::Network};
    const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

    #[test]
    fn direct_router_updates_respect_neighbor_state_link_timing_and_loss() {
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
        let mut live = Session::new(&project, Version::V2).unwrap();
        assert_eq!(
            live.exchange_local_v2_updates().unwrap(),
            V2UpdateExchange::default()
        );
        live.advance(Tick(SECOND)).unwrap();
        assert_eq!(
            live.exchange_local_v2_updates().unwrap(),
            V2UpdateExchange::default()
        );
        live.advance(Tick(11 * SECOND)).unwrap();
        let result = live.exchange_local_v2_updates().unwrap();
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
            assert_eq!(frame.wire_bytes, 114);
            assert_eq!(
                (receipt.at, receipt.arrived, receipt.update.area),
                (to, frame.arrived, 7)
            );
            assert_eq!(
                receipt.update.lsa.router,
                project.ospf_router_id(from.node).unwrap()
            );
            assert!(receipt.update.lsa.links.contains(&Link::PointToPoint {
                neighbor: project.ospf_router_id(to.node).unwrap(),
                local: project.interface_ipv4(from, false).unwrap().address(),
                cost: 10.try_into().unwrap(),
            }));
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
        let one = live.exchange_local_v2_updates().unwrap();
        assert_eq!(one.receipts.len(), 1);
        assert_eq!(one.receipts[0].from, a);
        live.set_port(a, false).unwrap();
        assert_eq!(
            live.exchange_local_v2_updates().unwrap(),
            V2UpdateExchange::default()
        );
        assert_eq!(
            Session::new(&project, Version::V3)
                .unwrap()
                .exchange_local_v2_updates(),
            Err(DirectError::UnsupportedEndpoint)
        );
    }

    #[test]
    fn announcements_include_own_passive_prefix_without_importing_another_area() {
        let (project, _, _, c, _) = super::super::database::tests::lab();
        let mut live = Session::new(&project, Version::V2).unwrap();
        live.advance(Tick(11 * SECOND)).unwrap();
        let stub = |str: &str| Network::new(str.parse().unwrap(), 24).unwrap();
        let result = live.exchange_local_v2_updates().unwrap();
        let rows: Vec<_> = result
            .receipts
            .iter()
            .filter(|row| row.from.node == c.node)
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert!(row.update.lsa.links.contains(&Link::Stub {
                network: stub("192.0.5.0"),
                cost: 5.try_into().unwrap()
            }));
            assert!(!row.update.lsa.links.iter().any(|entry| matches!(entry,
                Link::Stub {network, ..} if *network == stub("192.0.6.0")
            )));
        }
    }
}
