//! Apply configured allow/deny decisions at offline IPv4 router boundaries.
use super::{Drop, Frame, Lab, Protocol};
use netlab_topology::{
    Endpoint,
    acl::{Direction, Packet, Transport, Verdict},
};

fn packet(frame: &Frame) -> Option<Packet> {
    let transport = match frame.kind {
        Protocol::ArpRequest | Protocol::ArpReply => return None,
        Protocol::EchoRequest | Protocol::EchoReply | Protocol::TimeExceeded => Transport::Icmp,
        Protocol::Tcp(header) => Transport::Tcp {
            source: header.source,
            destination: header.destination,
        },
        Protocol::Udp {
            source,
            destination,
        } => Transport::Udp {
            source,
            destination,
        },
    };
    Some(Packet {
        source: frame.source,
        destination: frame.target,
        transport,
    })
}

impl Lab<'_> {
    pub(super) fn acl_allows(&mut self, at: Endpoint, direction: Direction, frame: &Frame) -> bool {
        self.acl_allows_with_view(at, direction, frame, None)
    }

    pub(super) fn acl_allows_with_view(
        &mut self,
        at: Endpoint,
        direction: Direction,
        frame: &Frame,
        logical: Option<&Frame>,
    ) -> bool {
        let Some((_, list)) = self
            .project
            .acl(at.node, false)
            .and_then(|config| config.binding(at.port, direction))
        else {
            return true;
        };
        let Some(packet) = packet(frame) else {
            return true;
        };
        let decision = list.evaluate(packet);
        let inspection = decision.verdict == Verdict::Deny
            && self.inspection_permits(at, direction, logical.unwrap_or(frame));
        let row = self
            .acl_hits
            .entry((at, direction, decision.rule))
            .or_default();
        let counter = match (decision.verdict, inspection) {
            (Verdict::Permit, _) => &mut row.permitted,
            (Verdict::Deny, true) => &mut row.inspection_returns,
            (Verdict::Deny, false) => &mut row.denied,
        };
        *counter = counter.saturating_add(1);
        if decision.verdict == Verdict::Deny && !inspection {
            self.frame_drop(
                at,
                Drop::AclDenied {
                    direction,
                    rule: decision.rule,
                },
            );
            false
        } else {
            true
        }
    }
}
