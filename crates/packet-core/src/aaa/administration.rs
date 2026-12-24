//! A simulated TCP round trip for a device-administration role exercise.
//! It neither performs the operation nor implements TACACS+ wire messages.
use super::{
    Decision, ExampleProof, ExchangeError, Operation, Policy, Principal, Reason, Request, Service,
    host,
};
use crate::tcp;
use netlab_topology::{NodeId, Profile, Project};
use std::{cell::Cell, num::NonZeroU16};

/// The simulated listener uses the number assigned by RFC 8907 §3.
pub const ADMINISTRATION_EXERCISE_PORT: NonZeroU16 = NonZeroU16::new(49).unwrap();
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(51_849).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdministrationTask {
    ViewSettings,
    EditSettings,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrationExchange {
    pub transport: tcp::Report,
    decision: Option<Decision>,
}

impl AdministrationExchange {
    pub fn decision(&self) -> Option<Decision> {
        self.decision
    }
}

pub fn exercise_administration(
    project: &Project,
    client: NodeId,
    server: NodeId,
    principal: Principal,
    example_proof: ExampleProof,
    task: AdministrationTask,
) -> Result<AdministrationExchange, ExchangeError> {
    let client = host(project, client, Profile::Computer)?;
    let server = host(project, server, Profile::Server)?;
    if client.address == server.address {
        return Err(ExchangeError::Endpoints);
    }
    let policy = project
        .aaa_config(server.port.node, false)
        .map(Policy::from)
        .unwrap_or_default();
    let record = [
        b'N',
        b'L',
        b'A',
        3,
        match principal {
            Principal::Visitor => 1,
            Principal::LabStudent => 2,
            Principal::LabOperator => 3,
        },
        match example_proof {
            ExampleProof::Matching => 1,
            ExampleProof::Incorrect => 2,
        },
        match task {
            AdministrationTask::ViewSettings => 1,
            AdministrationTask::EditSettings => 2,
        },
    ];
    let evaluated = Cell::new(None);
    let respond = |data: &[u8]| {
        if data != record {
            return Vec::new();
        }
        let decision = policy.decide(Request {
            service: Service::DeviceAdministration,
            principal,
            example_proof,
            operation: match task {
                AdministrationTask::ViewSettings => Operation::ViewVirtualSettings,
                AdministrationTask::EditSettings => Operation::EditVirtualSettings,
            },
        });
        let result = match decision.reason {
            Reason::Allowed => 1,
            Reason::UnrecognizedPrincipal => 2,
            Reason::IncorrectExampleProof => 3,
            Reason::InsufficientRole => 4,
            _ => return Vec::new(),
        };
        let response = [b'N', b'L', b'A', 4, record[4], record[5], record[6], result];
        evaluated.set(Some((decision, response)));
        response.to_vec()
    };
    let transport = tcp::exchange(
        project,
        &[client, server],
        policy.administration_enabled.then_some(tcp::Listener {
            socket: tcp::Socket {
                host: server.port,
                port: ADMINISTRATION_EXERCISE_PORT,
            },
            respond: &respond,
        }),
        tcp::Send {
            from: tcp::Socket {
                host: client.port,
                port: CLIENT_PORT,
            },
            destination: server.address,
            port: ADMINISTRATION_EXERCISE_PORT,
            data: &record,
        },
    )
    .map_err(ExchangeError::Network)?;
    let decision = match &transport.outcome {
        tcp::Outcome::Received(reply) => Some(
            evaluated
                .into_inner()
                .filter(|(_, expected)| reply.as_slice() == expected)
                .ok_or(ExchangeError::UnexpectedRecord)?
                .0,
        ),
        tcp::Outcome::Refused | tcp::Outcome::Failed(_) => None,
    };
    Ok(AdministrationExchange {
        transport,
        decision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Drop, aaa::test_support::routed_lab};
    use netlab_topology::aaa::Config;

    const ON: Config = Config {
        network_enabled: false,
        administration_enabled: true,
    };

    #[test]
    fn roles_are_evaluated_after_delivery_but_never_modify_a_device() {
        let (project, pc, server) = routed_lab(ON, true);
        let before = project.clone();
        for (role, task, expected) in [
            (
                Principal::LabStudent,
                AdministrationTask::ViewSettings,
                Reason::Allowed,
            ),
            (
                Principal::LabStudent,
                AdministrationTask::EditSettings,
                Reason::InsufficientRole,
            ),
            (
                Principal::LabOperator,
                AdministrationTask::EditSettings,
                Reason::Allowed,
            ),
        ] {
            let exchange =
                exercise_administration(&project, pc, server, role, ExampleProof::Matching, task)
                    .unwrap();
            assert!(matches!(
                exchange.transport.outcome,
                tcp::Outcome::Received(_)
            ));
            assert_eq!(exchange.decision().unwrap().reason, expected);
        }
        assert_eq!(project, before);
        assert_eq!(
            exercise_administration(
                &project,
                server,
                pc,
                Principal::LabStudent,
                ExampleProof::Matching,
                AdministrationTask::ViewSettings,
            ),
            Err(ExchangeError::Endpoints)
        );
    }

    #[test]
    fn refused_and_unreachable_are_distinct_and_neither_grants_permission() {
        for (settings, gateway, expected) in [
            (
                Config {
                    network_enabled: true,
                    administration_enabled: false,
                },
                true,
                tcp::Outcome::Refused,
            ),
            (ON, false, tcp::Outcome::Failed(Drop::ReplyOffSubnet)),
        ] {
            let (project, pc, server) = routed_lab(settings, gateway);
            let result = exercise_administration(
                &project,
                pc,
                server,
                Principal::LabOperator,
                ExampleProof::Matching,
                AdministrationTask::EditSettings,
            )
            .unwrap();
            assert_eq!(result.transport.outcome, expected);
            assert_eq!(result.decision(), None);
        }
    }
}
