//! Building blocks for the offline, classic IPv4 EIGRP teaching model.
use std::num::NonZeroU32;
mod hello;
mod update;
pub use crate::ipv6::direct::eigrp::{
    Candidate, HelloExchange, Neighbor, ProbeSources, Receipt, Route, Session, UpdateExchange,
    UpdateReceipt, exchange_initial_hellos,
};
pub use hello::Hello;
pub use update::{Advertisement, RouteMetric, Update, Vector};

pub const PROTOCOL: u8 = 88;
pub const ALL_ROUTERS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(224, 0, 0, 10);

/// Classic metric with default coefficients (bandwidth and delay only).
/// Bandwidth is in kbit/s; delay is in tens of microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metric {
    minimum_bandwidth: NonZeroU32,
    delay: u32,
}

impl Metric {
    /// Start with the outgoing interface of a directly attached destination.
    pub fn connected(bandwidth: NonZeroU32, delay: NonZeroU32) -> Option<Self> {
        Self::new(bandwidth, delay.get())
    }

    /// The local outgoing interface contributes its delay and can lower the
    /// bandwidth bottleneck. Overflow is treated as an unreachable path.
    pub fn prepend(self, bandwidth: NonZeroU32, delay: NonZeroU32) -> Option<Self> {
        Self::new(
            self.minimum_bandwidth.min(bandwidth),
            self.delay.checked_add(delay.get())?,
        )
    }

    fn new(minimum_bandwidth: NonZeroU32, delay: u32) -> Option<Self> {
        let metric = Self {
            minimum_bandwidth,
            delay,
        };
        metric.unscaled().checked_mul(256)?;
        Some(metric)
    }

    fn unscaled(self) -> u32 {
        // Saturation makes an oversized candidate fail the range check in new().
        (10_000_000u32 / self.minimum_bandwidth).saturating_add(self.delay)
    }

    pub fn distance(self) -> u32 {
        self.unscaled() * 256
    }

    pub fn minimum_bandwidth(self) -> NonZeroU32 {
        self.minimum_bandwidth
    }

    pub fn delay(self) -> u32 {
        self.delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    #[test]
    fn default_classic_composite_metric_uses_bottleneck_and_sum() {
        let attached = Metric::connected(n(100_000), n(10)).unwrap();
        assert_eq!(attached.distance(), 28_160);
        let remote = attached.prepend(n(1_544), n(2_000)).unwrap();
        assert_eq!(remote.minimum_bandwidth(), n(1_544));
        assert_eq!(remote.delay(), 2_010);
        assert_eq!(remote.distance(), 2_172_416);
        let next = remote.prepend(n(1_000_000), n(1)).unwrap();
        assert_eq!(next.minimum_bandwidth(), n(1_544));
        assert_eq!(next.distance(), remote.distance() + 256);
    }

    #[test]
    fn unrepresentable_distance_does_not_wrap_or_become_preferred() {
        let fast = n(10_000_000);
        let last = Metric::connected(fast, n(16_777_214)).unwrap();
        assert_eq!(last.distance(), 0xffff_ff00);
        assert!(last.prepend(fast, n(1)).is_none());
        assert!(last.prepend(fast, n(u32::MAX)).is_none());
        assert!(Metric::connected(n(1), n(u32::MAX)).is_none());
    }
}
