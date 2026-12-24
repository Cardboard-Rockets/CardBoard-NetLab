//! A network-access practice exchange between virtual in-project devices.
//! These fixed example records are not RADIUS messages.

use super::{
    Decision, ExampleProof, ExchangeError, Operation, Policy, Principal, Reason, Request, Service,
    host,
};
use crate::{UdpBinding, UdpReport, UdpSend, run_udp};
use netlab_topology::{NodeId, Profile, Project};
use std::num::NonZeroU16;

/// The simulated listener uses the number assigned by RFC 2865 §3.
pub const NETWORK_EXERCISE_PORT: NonZeroU16 = NonZeroU16::new(1_812).unwrap();
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(51_812).unwrap();

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkExchange {
    pub request: UdpReport,
    pub reply: Option<UdpReport>,
    decision: Option<Decision>,
}

impl NetworkExchange {
    /// A transport failure never looks like a role or identity decision.
    pub fn decision(&self) -> Option<Decision> {
        self.decision
    }
}

/// Select exact Computer and Server IDs in one topology. Only fixed scenario
/// choices are sent; no real authentication, routes, or host sockets are used.
pub fn exercise_network(
    project: &Project,
    client: NodeId,
    server: NodeId,
    principal: Principal,
    example_proof: ExampleProof,
) -> Result<NetworkExchange, ExchangeError> {
    let client = host(project, client, Profile::Computer)?;
    let server = host(project, server, Profile::Server)?;
    if client.address == server.address {
        return Err(ExchangeError::Endpoints);
    }
    let hosts = [client, server];
    let client_socket = UdpBinding {
        host: client.port,
        port: CLIENT_PORT,
    };
    let listener = UdpBinding {
        host: server.port,
        port: NETWORK_EXERCISE_PORT,
    };
    let sockets = [client_socket, listener];
    let policy = project
        .aaa_config(server.port.node, false)
        .map(Policy::from)
        .unwrap_or_default();
    let bytes = [
        b'N',
        b'L',
        b'A',
        1,
        match principal {
            Principal::Visitor => 1,
            Principal::LabStudent => 2,
            Principal::LabOperator => 3,
        },
        match example_proof {
            ExampleProof::Matching => 1,
            ExampleProof::Incorrect => 2,
        },
    ];
    let request = run_udp(
        project,
        &hosts,
        &sockets[..if policy.network_enabled { 2 } else { 1 }],
        UdpSend {
            from: client_socket,
            destination: server.address,
            port: NETWORK_EXERCISE_PORT,
            data: &bytes,
        },
    )
    .map_err(ExchangeError::Network)?;
    let Some(received) = &request.received else {
        return Ok(NetworkExchange {
            request,
            reply: None,
            decision: None,
        });
    };
    if !policy.network_enabled
        || received.to != listener
        || received.from != (client.address, CLIENT_PORT)
        || received.data != bytes
    {
        return Err(ExchangeError::UnexpectedRecord);
    }
    let decision = policy.decide(Request {
        service: Service::NetworkAccess,
        principal,
        example_proof,
        operation: Operation::JoinVirtualNetwork,
    });
    let outcome = match decision.reason {
        Reason::Allowed => 1,
        Reason::UnrecognizedPrincipal => 2,
        Reason::IncorrectExampleProof => 3,
        _ => return Err(ExchangeError::UnexpectedRecord),
    };
    let response = [b'N', b'L', b'A', 2, bytes[4], bytes[5], outcome];
    let reply = run_udp(
        project,
        &hosts,
        &sockets,
        UdpSend {
            from: listener,
            destination: client.address,
            port: CLIENT_PORT,
            data: &response,
        },
    )
    .map_err(ExchangeError::Network)?;
    if reply.received.as_ref().is_some_and(|received| {
        received.to != client_socket
            || received.from != (server.address, NETWORK_EXERCISE_PORT)
            || received.data != response
    }) {
        return Err(ExchangeError::UnexpectedRecord);
    }
    Ok(NetworkExchange {
        decision: reply.received.is_some().then_some(decision),
        request,
        reply: Some(reply),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};
    use netlab_topology::aaa::Config;

    fn lab(enabled: bool, gateway: bool) -> (Project, NodeId, NodeId) {
        super::super::test_support::routed_lab(
            Config {
                network_enabled: enabled,
                administration_enabled: true,
            },
            gateway,
        )
    }

    #[test]
    fn exact_routed_exchange_accepts_and_rejects_without_mutating_the_project() {
        let (project, pc, server) = lab(true, true);
        let before = project.clone();
        for (principal, proof, reason) in [
            (
                Principal::LabStudent,
                ExampleProof::Matching,
                Reason::Allowed,
            ),
            (
                Principal::LabOperator,
                ExampleProof::Incorrect,
                Reason::IncorrectExampleProof,
            ),
            (
                Principal::Visitor,
                ExampleProof::Matching,
                Reason::UnrecognizedPrincipal,
            ),
        ] {
            let result = exercise_network(&project, pc, server, principal, proof).unwrap();
            assert_eq!(result.decision().unwrap().reason, reason);
            assert_eq!(
                result.request.received.as_ref().unwrap().to.host.node,
                server
            );
            let reply = result.reply.unwrap().received.unwrap();
            assert_eq!(reply.from.1, NETWORK_EXERCISE_PORT);
            assert_eq!(reply.to.host.node, pc);
        }
        assert_eq!(project, before);
        assert_eq!(
            exercise_network(
                &project,
                server,
                pc,
                Principal::LabStudent,
                ExampleProof::Matching
            ),
            Err(ExchangeError::Endpoints)
        );
    }

    #[test]
    fn no_listener_and_no_reverse_route_do_not_produce_any_decision() {
        let (project, pc, server) = lab(false, true);
        let disabled = exercise_network(
            &project,
            pc,
            server,
            Principal::LabStudent,
            ExampleProof::Matching,
        )
        .unwrap();
        assert!(disabled.request.received.is_none() && disabled.reply.is_none());
        assert_eq!(disabled.decision(), None);
        assert!(disabled.request.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
        let (project, pc, server) = lab(true, false);
        let no_reply = exercise_network(
            &project,
            pc,
            server,
            Principal::LabStudent,
            ExampleProof::Matching,
        )
        .unwrap();
        assert!(no_reply.request.received.is_some());
        assert_eq!(no_reply.decision(), None);
        assert!(no_reply.reply.unwrap().trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::OffSubnet,
                ..
            }
        )));
    }
}
