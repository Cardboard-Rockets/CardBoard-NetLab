//! Shared timing and deterministic virtual link effects.
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::{Endpoint, LinkEffects};
use std::collections::BTreeMap;

pub(super) fn copper_rate(speed_mbps: u16, effects: LinkEffects) -> u64 {
    let negotiated_kbps = u32::from(speed_mbps) * 1_000;
    u64::from(
        effects
            .rate_kbps
            .unwrap_or(negotiated_kbps)
            .min(negotiated_kbps),
    ) * 1_000
}

pub(super) fn serialization(bytes: usize, rate_bps: u64) -> u64 {
    (bytes as u64 * 8_000_000).div_ceil(rate_bps * MICROS_PER_TICK)
}

pub(super) fn propagation(effects: LinkEffects) -> u64 {
    (u64::from(effects.delay_ms) * 1_000).div_ceil(MICROS_PER_TICK)
}

/// Deterministic simulation only; one state per physical direction.
pub(super) fn sample_loss(
    loss_state: &mut BTreeMap<Endpoint, u64>,
    from: Endpoint,
    to: Endpoint,
    effects: LinkEffects,
) -> bool {
    if effects.loss_per_mille == 0 {
        return false;
    }
    let state = loss_state
        .entry(from)
        .or_insert_with(|| u64::from(effects.seed) * 2 + u64::from(from < to));
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    ((*state >> 32) % 1_000) < u64::from(effects.loss_per_mille)
}
