//! Volatile, bounded log of decisions from controlled lab examples.
//! No credential, principal, endpoint, command, or host time is retained.

use super::{
    AdministrationExchange, AdministrationTask, Decision, ExampleProof, ExchangeError,
    NetworkExchange, Policy, Principal, Reason, Request, Service, exercise_administration,
    exercise_network,
};
use netlab_topology::{NodeId, Project};
use std::collections::VecDeque;

pub const MAX_RECENT: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub allowed: u64,
    pub denied: u64,
    pub unavailable: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub ordinal: u64,
    pub service: Service,
    pub decision: Decision,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Journal {
    sequence: u64,
    network: Totals,
    administration: Totals,
    recent: VecDeque<Event>,
}

impl Journal {
    pub fn totals(&self, service: Service) -> Totals {
        match service {
            Service::NetworkAccess => self.network,
            Service::DeviceAdministration => self.administration,
        }
    }

    pub fn recent(&self) -> impl DoubleEndedIterator<Item = Event> + ExactSizeIterator + '_ {
        self.recent.iter().copied()
    }

    /// Evaluate an explicitly local teaching example; this does not establish a
    /// session or validate a request outside the simulation.
    pub fn evaluate_local(&mut self, policy: Policy, request: Request) -> Decision {
        let decision = policy.decide(request);
        self.record(request.service, decision);
        decision
    }

    /// Run one offline network-access exchange and record its delivered
    /// decision, if any. Transport failures remain in the returned report.
    pub fn run_network(
        &mut self,
        project: &Project,
        client: NodeId,
        server: NodeId,
        principal: Principal,
        example_proof: ExampleProof,
    ) -> Result<NetworkExchange, ExchangeError> {
        let exchange = exercise_network(project, client, server, principal, example_proof)?;
        if let Some(decision) = exchange.decision() {
            self.record(Service::NetworkAccess, decision);
        }
        Ok(exchange)
    }

    /// The caller cannot submit an earlier report as a fresh decision.
    pub fn run_administration(
        &mut self,
        project: &Project,
        client: NodeId,
        server: NodeId,
        principal: Principal,
        example_proof: ExampleProof,
        task: AdministrationTask,
    ) -> Result<AdministrationExchange, ExchangeError> {
        let exchange =
            exercise_administration(project, client, server, principal, example_proof, task)?;
        if let Some(decision) = exchange.decision() {
            self.record(Service::DeviceAdministration, decision);
        }
        Ok(exchange)
    }

    fn record(&mut self, service: Service, decision: Decision) {
        let totals = match service {
            Service::NetworkAccess => &mut self.network,
            Service::DeviceAdministration => &mut self.administration,
        };
        let counter = if decision.reason == Reason::ServiceOff {
            &mut totals.unavailable
        } else if decision.allows() {
            &mut totals.allowed
        } else {
            &mut totals.denied
        };
        *counter = counter.saturating_add(1);
        self.sequence = self.sequence.saturating_add(1);
        if self.recent.len() == MAX_RECENT {
            self.recent.pop_front();
        }
        self.recent.push_back(Event {
            ordinal: self.sequence,
            service,
            decision,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aaa::{ExampleProof, Operation, Principal};

    const ENABLED: Policy = Policy {
        network_enabled: true,
        administration_enabled: true,
    };
    const NETWORK: Request = Request {
        service: Service::NetworkAccess,
        principal: Principal::LabStudent,
        example_proof: ExampleProof::Matching,
        operation: Operation::JoinVirtualNetwork,
    };

    #[test]
    fn totals_separate_services_and_outcomes_without_storing_case_inputs() {
        let mut journal = Journal::default();
        assert!(journal.evaluate_local(ENABLED, NETWORK).allows());
        assert_eq!(
            journal.evaluate_local(Policy::default(), NETWORK).reason,
            Reason::ServiceOff
        );
        let admin = Request {
            service: Service::DeviceAdministration,
            operation: Operation::EditVirtualSettings,
            ..NETWORK
        };
        assert_eq!(
            journal.evaluate_local(ENABLED, admin).reason,
            Reason::InsufficientRole
        );
        assert!(
            journal
                .evaluate_local(
                    ENABLED,
                    Request {
                        principal: Principal::LabOperator,
                        ..admin
                    }
                )
                .allows()
        );
        assert_eq!(
            journal.totals(Service::NetworkAccess),
            Totals {
                allowed: 1,
                denied: 0,
                unavailable: 1
            }
        );
        assert_eq!(
            journal.totals(Service::DeviceAdministration),
            Totals {
                allowed: 1,
                denied: 1,
                unavailable: 0
            }
        );
        let rows: Vec<_> = journal.recent().collect();
        assert_eq!(
            rows.iter().map(|event| event.ordinal).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(rows[2].decision.reason, Reason::InsufficientRole);
        assert!(!format!("{rows:?}").contains("LabStudent"));
        assert!(!format!("{rows:?}").contains("Matching"));
    }

    #[test]
    fn only_a_delivered_network_decision_updates_the_corresponding_totals() {
        use crate::aaa::test_support::routed_lab;
        use netlab_topology::aaa::Config;
        let config = Config {
            network_enabled: true,
            administration_enabled: true,
        };
        let (project, pc, server) = routed_lab(config, true);
        let mut journal = Journal::default();
        for proof in [ExampleProof::Matching, ExampleProof::Incorrect] {
            let network = journal
                .run_network(&project, pc, server, Principal::LabStudent, proof)
                .unwrap();
            assert!(network.decision().is_some());
        }
        for task in [
            AdministrationTask::EditSettings,
            AdministrationTask::ViewSettings,
        ] {
            let admin = journal
                .run_administration(
                    &project,
                    pc,
                    server,
                    Principal::LabStudent,
                    ExampleProof::Matching,
                    task,
                )
                .unwrap();
            assert!(admin.decision().is_some());
        }
        for state in [Service::NetworkAccess, Service::DeviceAdministration] {
            assert_eq!(
                journal.totals(state),
                Totals {
                    allowed: 1,
                    denied: 1,
                    unavailable: 0
                }
            );
        }
        for (settings, gateway) in [(Config::default(), true), (config, false)] {
            let (failing, pc, server) = routed_lab(settings, gateway);
            let result = journal
                .run_network(
                    &failing,
                    pc,
                    server,
                    Principal::LabStudent,
                    ExampleProof::Matching,
                )
                .unwrap();
            assert_eq!(result.decision(), None);
            let result = journal
                .run_administration(
                    &failing,
                    pc,
                    server,
                    Principal::LabStudent,
                    ExampleProof::Matching,
                    AdministrationTask::ViewSettings,
                )
                .unwrap();
            assert_eq!(result.decision(), None);
            assert_eq!(
                journal.run_network(
                    &failing,
                    server,
                    pc,
                    Principal::LabStudent,
                    ExampleProof::Matching,
                ),
                Err(ExchangeError::Endpoints)
            );
        }
        let rows: Vec<_> = journal.recent().collect();
        assert_eq!(
            rows.iter().map(|event| event.ordinal).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert_eq!(rows[1].decision.reason, Reason::IncorrectExampleProof);
        assert_eq!(rows[2].decision.reason, Reason::InsufficientRole);
        assert_eq!(Journal::default().recent().len(), 0);
    }

    #[test]
    fn oldest_rows_evict_without_losing_totals_and_instances_are_independent() {
        let mut journal = Journal::default();
        for _ in 0..MAX_RECENT + 4 {
            journal.evaluate_local(ENABLED, NETWORK);
        }
        assert_eq!(journal.recent().len(), MAX_RECENT);
        assert_eq!(journal.recent().next().unwrap().ordinal, 5);
        assert_eq!(
            journal.recent().next_back().unwrap().ordinal,
            (MAX_RECENT + 4) as u64
        );
        assert_eq!(
            journal.totals(Service::NetworkAccess).allowed,
            (MAX_RECENT + 4) as u64
        );
        assert_eq!(Journal::default().recent().len(), 0);
    }
}
