//! Decision model for a teaching-only AAA exercise. Inputs are synthetic
//! enum choices, not a credential store, a login endpoint or a wire client.

use crate::{Endpoint, Host};
use netlab_topology::{NodeId, Profile, Project};

mod accounting;
mod administration;
mod network;
pub use accounting::{Event, Journal, MAX_RECENT, Totals};
pub use administration::{
    ADMINISTRATION_EXERCISE_PORT, AdministrationExchange, AdministrationTask,
    exercise_administration,
};
pub use network::{NETWORK_EXERCISE_PORT, NetworkExchange, exercise_network};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    Endpoints,
    Network(crate::Error),
    UnexpectedRecord,
}

fn host(project: &Project, node: NodeId, expected: Profile) -> Result<Host, ExchangeError> {
    if !project.node(node).is_some_and(|n| n.profile == expected) {
        return Err(ExchangeError::Endpoints);
    }
    let ip = project
        .host_ipv4(node, false)
        .ok_or(ExchangeError::Endpoints)?;
    Ok(Host {
        port: Endpoint { node, port: 0 },
        address: ip.address(),
        prefix: ip.prefix(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Service {
    /// Network access in the RADIUS exercise.
    NetworkAccess,
    /// Device administration in the TACACS+ exercise.
    DeviceAdministration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Principal {
    Visitor,
    LabStudent,
    LabOperator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExampleProof {
    Matching,
    Incorrect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    JoinVirtualNetwork,
    ViewVirtualSettings,
    EditVirtualSettings,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub service: Service,
    pub principal: Principal,
    pub example_proof: ExampleProof,
    pub operation: Operation,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    pub network_enabled: bool,
    pub administration_enabled: bool,
}

impl From<netlab_topology::aaa::Config> for Policy {
    fn from(config: netlab_topology::aaa::Config) -> Self {
        Self {
            network_enabled: config.network_enabled,
            administration_enabled: config.administration_enabled,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    NotAttempted,
    Rejected,
    Accepted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authorization {
    NotEvaluated,
    Denied,
    Allowed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    ServiceOff,
    UnrecognizedPrincipal,
    IncorrectExampleProof,
    WrongServiceForOperation,
    InsufficientRole,
    Allowed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub authentication: Authentication,
    pub authorization: Authorization,
    pub reason: Reason,
}

impl Decision {
    pub fn allows(self) -> bool {
        self.authentication == Authentication::Accepted
            && self.authorization == Authorization::Allowed
    }
}

impl Policy {
    pub fn decide(self, request: Request) -> Decision {
        let enabled = match request.service {
            Service::NetworkAccess => self.network_enabled,
            Service::DeviceAdministration => self.administration_enabled,
        };
        let (authentication, authorization, reason) = if !enabled {
            (
                Authentication::NotAttempted,
                Authorization::NotEvaluated,
                Reason::ServiceOff,
            )
        } else if request.principal == Principal::Visitor {
            (
                Authentication::Rejected,
                Authorization::NotEvaluated,
                Reason::UnrecognizedPrincipal,
            )
        } else if request.example_proof != ExampleProof::Matching {
            (
                Authentication::Rejected,
                Authorization::NotEvaluated,
                Reason::IncorrectExampleProof,
            )
        } else {
            let reason = match (request.service, request.operation) {
                (Service::NetworkAccess, Operation::JoinVirtualNetwork)
                | (Service::DeviceAdministration, Operation::ViewVirtualSettings) => {
                    Reason::Allowed
                }
                (Service::DeviceAdministration, Operation::EditVirtualSettings) => {
                    if request.principal == Principal::LabOperator {
                        Reason::Allowed
                    } else {
                        Reason::InsufficientRole
                    }
                }
                _ => Reason::WrongServiceForOperation,
            };
            (
                Authentication::Accepted,
                if reason == Reason::Allowed {
                    Authorization::Allowed
                } else {
                    Authorization::Denied
                },
                reason,
            )
        };
        Decision {
            authentication,
            authorization,
            reason,
        }
    }
}

#[cfg(test)]
mod test_support {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position, aaa::Config};
    pub(super) fn routed_lab(config: Config, gateway: bool) -> (Project, NodeId, NodeId) {
        let mut project = Project::default();
        let mut add = |profile, name: &str, x| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x, y: 180 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "Workstation", 145);
        let router = add(Profile::Router, "Transit", 390);
        let server = add(Profile::Server, "Сервер", 635);
        for (port, hop, address, next_hop) in [
            (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
            (
                server,
                Endpoint { port: 1, ..router },
                [198, 51, 100, 30],
                [198, 51, 100, 1],
            ),
        ] {
            let next_hop = next_hop.into();
            project
                .apply(Command::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address.into(), 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(
                    port.node,
                    (port != server || gateway).then_some(next_hop),
                )
                .unwrap();
            project
                .set_running_interface_ipv4(hop, HostIpv4::new(next_hop, 24).ok())
                .unwrap();
        }
        project
            .set_running_aaa_config(server.node, Some(config))
            .unwrap();
        (project, pc.node, server.node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_authentication_never_runs_authorization() {
        for service in [Service::NetworkAccess, Service::DeviceAdministration] {
            for principal in [
                Principal::Visitor,
                Principal::LabStudent,
                Principal::LabOperator,
            ] {
                let mut request = Request {
                    service,
                    principal,
                    example_proof: ExampleProof::Matching,
                    operation: Operation::EditVirtualSettings,
                };
                let disabled = Policy::default().decide(request);
                assert_eq!(
                    disabled,
                    Decision {
                        authentication: Authentication::NotAttempted,
                        authorization: Authorization::NotEvaluated,
                        reason: Reason::ServiceOff
                    }
                );
                request.example_proof = ExampleProof::Incorrect;
                let enabled = Policy {
                    network_enabled: true,
                    administration_enabled: true,
                }
                .decide(request);
                assert_eq!(enabled.authentication, Authentication::Rejected);
                assert_eq!(enabled.authorization, Authorization::NotEvaluated);
                assert!(!enabled.allows());
            }
        }
        let allowed_network = Policy {
            network_enabled: true,
            administration_enabled: false,
        };
        assert_eq!(
            allowed_network
                .decide(Request {
                    service: Service::NetworkAccess,
                    principal: Principal::Visitor,
                    example_proof: ExampleProof::Matching,
                    operation: Operation::JoinVirtualNetwork,
                })
                .reason,
            Reason::UnrecognizedPrincipal
        );
    }

    #[test]
    fn authentication_is_not_equivalent_to_authorization() {
        let policy = Policy {
            network_enabled: true,
            administration_enabled: true,
        };
        for principal in [Principal::LabStudent, Principal::LabOperator] {
            for (service, operation, reason) in [
                (
                    Service::NetworkAccess,
                    Operation::JoinVirtualNetwork,
                    Reason::Allowed,
                ),
                (
                    Service::NetworkAccess,
                    Operation::ViewVirtualSettings,
                    Reason::WrongServiceForOperation,
                ),
                (
                    Service::NetworkAccess,
                    Operation::EditVirtualSettings,
                    Reason::WrongServiceForOperation,
                ),
                (
                    Service::DeviceAdministration,
                    Operation::JoinVirtualNetwork,
                    Reason::WrongServiceForOperation,
                ),
                (
                    Service::DeviceAdministration,
                    Operation::ViewVirtualSettings,
                    Reason::Allowed,
                ),
                (
                    Service::DeviceAdministration,
                    Operation::EditVirtualSettings,
                    if principal == Principal::LabOperator {
                        Reason::Allowed
                    } else {
                        Reason::InsufficientRole
                    },
                ),
            ] {
                let decision = policy.decide(Request {
                    service,
                    principal,
                    example_proof: ExampleProof::Matching,
                    operation,
                });
                assert_eq!(decision.authentication, Authentication::Accepted);
                assert_eq!(decision.reason, reason);
                assert_eq!(decision.allows(), reason == Reason::Allowed);
            }
        }
    }
}
