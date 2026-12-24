//! Runtime source admission for standalone copper access ports in virtual probes.
use netlab_topology::{
    Endpoint, Project,
    port_security::{Port, Violation},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortStatus {
    pub learned: BTreeSet<[u8; 6]>,
    pub violations: u32,
    pub disabled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    Forward,
    SilentDrop,
    Violation,
    Disabled,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Runtime(BTreeMap<Endpoint, PortStatus>);

impl Runtime {
    pub fn status(&self, port: Endpoint) -> Option<&PortStatus> {
        self.0.get(&port)
    }

    pub(crate) fn disabled(&self, port: Endpoint) -> bool {
        self.status(port).is_some_and(|status| status.disabled)
    }

    pub(crate) fn recover(&mut self, port: Endpoint) -> bool {
        let Some(status) = self.0.get_mut(&port).filter(|status| status.disabled) else {
            return false;
        };
        status.disabled = false;
        status.learned.clear();
        true
    }

    pub(crate) fn retain_unchanged(&mut self, before: &Project, after: &Project) {
        self.0.retain(|port, _| {
            let previous = before
                .port_security(port.node, false)
                .and_then(|cfg| cfg.port(port.port));
            let next = after
                .port_security(port.node, false)
                .and_then(|cfg| cfg.port(port.port));
            previous.is_some() && previous == next
        });
    }

    pub(crate) fn admit(&mut self, port: Endpoint, policy: &Port, source: [u8; 6]) -> Decision {
        if self.disabled(port) {
            return Decision::Disabled;
        }
        if policy.addresses().contains(&source) {
            return Decision::Forward;
        }
        let status = self.0.entry(port).or_default();
        if source != [0; 6] && source[0] & 1 == 0 {
            if status.learned.contains(&source) {
                return Decision::Forward;
            }
            if policy.addresses().len() + status.learned.len() < usize::from(policy.maximum()) {
                status.learned.insert(source);
                return Decision::Forward;
            }
        }
        match policy.violation() {
            Violation::Protect => Decision::SilentDrop,
            Violation::Restrict | Violation::Shutdown => {
                status.violations = status.violations.saturating_add(1);
                status.disabled = policy.violation() == Violation::Shutdown;
                Decision::Violation
            }
        }
    }
}
