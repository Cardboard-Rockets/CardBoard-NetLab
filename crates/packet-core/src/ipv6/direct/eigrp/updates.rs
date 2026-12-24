use super::{
    DirectError, Endpoint, Exchange, ExchangeKind, GROUP, Project, Session, Tick, Wire, mac,
    packet, read_payload, senders,
};
use crate::eigrp::{Advertisement, Metric, RouteMetric, Update};
use netlab_topology::{NodeId, routing::Network};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
};

const KIND: ExchangeKind = ExchangeKind::EigrpUpdate;
// At most 64 senders * four in-flight packets = the Wire queue's capacity.
const PER_ROUND: usize = 4;
// At most two batches: even if discovery persists, unrefreshed Updates expire.
const ADVERTISED_LIMIT: usize = 2 * PER_ROUND;
pub(super) const DEFAULT_MTU: NonZeroU16 = NonZeroU16::new(1500).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UpdateReceipt {
    pub from: Endpoint,
    pub at: Endpoint,
    pub source: Ipv4Addr,
    /// Relative arrival in this isolated exchange, not in the live session.
    pub arrived: Tick,
    pub update: Update,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpdateExchange {
    pub receipts: Vec<UpdateReceipt>,
    pub exchanges: Vec<Exchange>,
}

pub(super) fn connected(
    project: &Project,
    router: NodeId,
    asn: NonZeroU16,
) -> BTreeMap<Network, (Metric, NonZeroU16)> {
    let mut attached = BTreeMap::new();
    for (end, address) in project.active_routed_links(router) {
        let Some(config) = project.eigrp_interface(end, false) else {
            continue;
        };
        if config.asn != asn {
            continue;
        }
        let Some(network) = Network::containing(address.address(), address.prefix()) else {
            continue;
        };
        let Some(metric) = Metric::connected(config.bandwidth_kbps, config.delay_tens_us) else {
            continue;
        };
        let mtu = project
            .copper_settings(end, false)
            .and_then(|value| NonZeroU16::new(value.mtu))
            .unwrap_or(DEFAULT_MTU);
        attached
            .entry(network)
            .and_modify(|(previous, previous_mtu): &mut (Metric, NonZeroU16)| {
                if metric.distance() < previous.distance() {
                    (*previous, *previous_mtu) = (metric, mtu);
                }
            })
            .or_insert((metric, mtu));
    }
    attached
}

impl Session {
    /// Diagnostic for one isolated exchange of local advertisements. Does not
    /// install routes, create adjacencies, or advance the live session clock.
    pub fn exchange_local_updates(&self) -> Result<UpdateExchange, DirectError> {
        self.exchange_updates(NonZeroU32::MIN, &mut BTreeMap::new(), false)
    }

    pub(super) fn exchange_updates(
        &self,
        sequence: NonZeroU32,
        loss: &mut BTreeMap<Endpoint, u64>,
        relay: bool,
    ) -> Result<UpdateExchange, DirectError> {
        let mut active = senders(&self.project)?;
        active.retain(|&at, _| self.mutually_discovered(at));
        if active.is_empty() {
            return Ok(UpdateExchange::default());
        }
        let learned = if relay {
            self.forwarding_snapshot()
        } else {
            BTreeMap::new()
        };
        let mut wire = Wire::for_family(&self.project, super::super::transport::Family::Ipv4)?;
        let mut previous_loss = loss.clone();
        wire.swap_loss_state(&mut previous_loss);
        for (&at, sender) in &active {
            let neighbor_net =
                Network::containing(sender.address.address(), sender.address.prefix())
                    .ok_or(DirectError::InvalidAddress)?;
            let mut advertised = connected(&self.project, at.node, sender.asn)
                .into_iter()
                .filter(|(network, _)| *network != neighbor_net)
                .map(|(network, (metric, mtu))| {
                    (
                        network,
                        RouteMetric::Reachable {
                            vector: metric.into(),
                            mtu,
                            hops: 0,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            for route in learned.get(&at.node).into_iter().flatten() {
                if route.interface == at || route.network == neighbor_net {
                    continue;
                }
                advertised
                    .entry(route.network)
                    .or_insert(RouteMetric::Reachable {
                        vector: route.vector,
                        mtu: route.mtu,
                        hops: route.hops,
                    });
            }
            let limit = if relay { ADVERTISED_LIMIT } else { PER_ROUND };
            if advertised.len() > limit {
                return Err(DirectError::Scheduler);
            }
            let offset = if advertised.len() > PER_ROUND && sequence.get().is_multiple_of(2) {
                PER_ROUND
            } else {
                0
            };
            for (network, metric) in advertised.into_iter().skip(offset).take(PER_ROUND) {
                let update = Update {
                    asn: sender.asn,
                    sequence,
                    route: Advertisement { network, metric },
                };
                let body = update.encode().ok_or(DirectError::Frame)?;
                let packet = packet(sender.address.address(), &body)?;
                match wire.send_payload(at, GROUP, KIND, &packet) {
                    Ok(())
                    | Err(
                        DirectError::Link(_)
                        | DirectError::MtuExceeded
                        | DirectError::UnsupportedEndpoint,
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let mut receipts = Vec::new();
        while let Some(delivered) = wire.next_receiver(true)? {
            let at = delivered.at;
            let Some(&local) = active.get(&at) else {
                continue;
            };
            let from = local.peer;
            let Some(&remote) = active.get(&from) else {
                continue;
            };
            if delivered.kind != KIND
                || delivered.header.to != GROUP
                || delivered.header.from != mac(from)?
            {
                continue;
            }
            let Some(update) =
                read_payload(local, remote, &delivered.payload).and_then(Update::decode)
            else {
                continue;
            };
            if update.asn != local.asn || update.asn != remote.asn {
                continue;
            }
            receipts.push(UpdateReceipt {
                from,
                at,
                source: remote.address.address(),
                arrived: wire.now(),
                update,
            });
        }
        wire.swap_loss_state(loss);
        Ok(UpdateExchange {
            receipts,
            exchanges: wire.exchanges,
        })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{pair, set_address, settings};
    use super::*;
    use netlab_topology::{Applied, Command, LinkEffects, Position, Profile, eigrp::Mode};

    pub(in crate::ipv6::direct::eigrp) fn add_stub(
        project: &mut netlab_topology::Project,
        router: Endpoint,
        addr: &str,
    ) -> netlab_topology::NodeId {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Computer,
                name: format!("PC-{addr}"),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!("computer")
        };
        let port = Endpoint { port: 1, ..router };
        project
            .apply(Command::Connect {
                a: port,
                b: Endpoint { node, port: 0 },
                cable: None,
            })
            .unwrap();
        set_address(project, port, addr);
        project
            .set_running_eigrp_interface(port, Some(settings(7, Mode::Passive)))
            .unwrap();
        node
    }

    #[test]
    fn only_mutual_neighbors_receive_connected_updates_from_the_actual_peer() {
        let (mut project, a, b, link) = pair();
        add_stub(&mut project, a, "198.51.100.1");
        add_stub(&mut project, b, "203.0.113.1");
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut session = Session::new(&project).unwrap();
        assert_eq!(
            session.exchange_local_updates().unwrap(),
            UpdateExchange::default()
        );
        session.advance(Tick(1000)).unwrap();
        assert!(session.mutually_discovered(a));
        let report = session.exchange_local_updates().unwrap();
        assert_eq!(report.exchanges.len(), 2);
        assert_eq!(report.receipts.len(), 2);
        for (from, to, dest, source) in [
            (a, b, "198.51.100.0", "192.0.2.1"),
            (b, a, "203.0.113.0", "192.0.2.2"),
        ] {
            let receipt = report.receipts.iter().find(|r| r.at == to).unwrap();
            let frame = report.exchanges.iter().find(|row| row.to == to).unwrap();
            assert_eq!(
                (receipt.from, receipt.source),
                (from, source.parse::<Ipv4Addr>().unwrap())
            );
            assert_eq!(
                receipt.update.route.network,
                Network::new(dest.parse().unwrap(), 24).unwrap()
            );
            assert_eq!(receipt.update.asn.get(), 7);
            assert_eq!(receipt.update.sequence.get(), 1);
            let RouteMetric::Reachable { vector, hops, .. } = receipt.update.route.metric else {
                panic!("reachable")
            };
            assert_eq!((vector.distance(), hops), (28_160, 0));
            assert_eq!(
                (frame.from, frame.kind, frame.wire_bytes, frame.arrived),
                (from, KIND, 86, receipt.arrived)
            );
            assert!(
                (frame.arrived.0 - frame.sent.0) * netlab_simulation_core::MICROS_PER_TICK
                    >= 50_000
            );
        }
        assert_eq!(session.now(), Tick(1000));
        session
            .set_link_effects(
                link,
                LinkEffects {
                    loss_per_mille: 500,
                    seed: 2,
                    ..LinkEffects::default()
                },
            )
            .unwrap();
        let partial = session.exchange_local_updates().unwrap();
        assert_eq!(partial.receipts.len(), 1);
        assert_eq!((partial.receipts[0].from, partial.receipts[0].at), (a, b));
        session.set_port(b, false).unwrap();
        assert_eq!(
            session.exchange_local_updates().unwrap(),
            UpdateExchange::default()
        );
    }
}
