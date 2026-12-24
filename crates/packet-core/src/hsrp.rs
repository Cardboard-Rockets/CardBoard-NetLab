//! Offline first-hop redundancy lab. This isn't a Cisco wire implementation.
pub use crate::ipv6::direct::hsrp::{
    HelloExchange, Observation, Receipt, Role, Session, exchange_initial_hellos,
};
