use crate::{Applied, Command, Endpoint, Error, Medium, NodeId, Topology};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Persisted configuration only. No socket, timer, or learning-table state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    disabled_ports: BTreeSet<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceConfig {
    running: PortConfig,
    startup: PortConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Project {
    topology: Topology,
    configs: BTreeMap<NodeId, DeviceConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigurationSnapshot(Vec<(NodeId, DeviceConfig)>);

impl std::ops::Deref for Project {
    type Target = Topology;

    fn deref(&self) -> &Topology {
        &self.topology
    }
}

impl Project {
    pub fn from_topology(topology: Topology) -> Self {
        Self {
            topology,
            configs: BTreeMap::new(),
        }
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        let deleted = if let Command::Remove(id) = &command {
            Some(*id)
        } else {
            None
        };
        let result = self.topology.apply(command)?;
        if let Some(id) = deleted {
            self.configs.remove(&id);
        }
        Ok(result)
    }

    pub fn copy_device(
        &mut self,
        source: NodeId,
        name: String,
        position: crate::Position,
    ) -> Result<NodeId, Error> {
        let profile = self.node(source).ok_or(Error::UnknownNode)?.profile;
        let config = self.configs.get(&source).cloned();
        let Applied::NodeAdded(id) = self.apply(Command::Add {
            profile,
            name,
            position,
        })?
        else {
            return Err(Error::InvalidSnapshot);
        };
        if let Some(config) = config {
            self.configs.insert(id, config);
        }
        Ok(id)
    }

    pub fn historical(mut self, current: &Self) -> Self {
        self.topology = self.topology.historical(&current.topology);
        self
    }

    fn configurable(&self, endpoint: Endpoint) -> bool {
        self.node(endpoint.node)
            .and_then(|node| node.profile.ports().get(usize::from(endpoint.port)))
            .is_some_and(|medium| *medium != Medium::Console)
    }

    pub fn enabled(&self, endpoint: Endpoint, startup: bool) -> Option<bool> {
        self.configurable(endpoint).then(|| {
            !self.configs.get(&endpoint.node).is_some_and(|config| {
                let mode = if startup {
                    &config.startup
                } else {
                    &config.running
                };
                mode.disabled_ports.contains(&endpoint.port)
            })
        })
    }

    pub fn set_running_port(&mut self, endpoint: Endpoint, enabled: bool) -> Result<(), Error> {
        if !self.configurable(endpoint) {
            return Err(Error::UnknownPort);
        }
        if enabled {
            if let Some(config) = self.configs.get_mut(&endpoint.node) {
                config.running.disabled_ports.remove(&endpoint.port);
            }
            self.prune(endpoint.node);
        } else {
            self.configs
                .entry(endpoint.node)
                .or_default()
                .running
                .disabled_ports
                .insert(endpoint.port);
        }
        Ok(())
    }

    pub fn copy_running_to_startup(&mut self, node: NodeId) -> Result<(), Error> {
        if self.node(node).is_none() {
            return Err(Error::UnknownNode);
        }
        if let Some(config) = self.configs.get_mut(&node) {
            config.startup = config.running.clone();
        }
        self.prune(node);
        Ok(())
    }

    pub fn restore_startup(&mut self, node: NodeId) -> Result<(), Error> {
        if self.node(node).is_none() {
            return Err(Error::UnknownNode);
        }
        if let Some(config) = self.configs.get_mut(&node) {
            config.running = config.startup.clone();
        }
        self.prune(node);
        Ok(())
    }

    fn prune(&mut self, node: NodeId) {
        if self
            .configs
            .get(&node)
            .is_some_and(|cfg| *cfg == DeviceConfig::default())
        {
            self.configs.remove(&node);
        }
    }

    pub fn configuration_snapshot(&self) -> ConfigurationSnapshot {
        ConfigurationSnapshot(
            self.configs
                .iter()
                .map(|(&id, cfg)| (id, cfg.clone()))
                .collect(),
        )
    }

    pub fn with_configuration(mut self, snapshot: ConfigurationSnapshot) -> Result<Self, Error> {
        self.configs.clear();
        for (node, config) in snapshot.0 {
            if self.node(node).is_none()
                || config == DeviceConfig::default()
                || config
                    .running
                    .disabled_ports
                    .iter()
                    .chain(&config.startup.disabled_ports)
                    .any(|&port| !self.configurable(Endpoint { node, port }))
                || self.configs.insert(node, config).is_some()
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        Ok(self)
    }
}
