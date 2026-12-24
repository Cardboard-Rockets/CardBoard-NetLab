use super::Metric;
use crate::wire::internet_checksum;
use netlab_topology::routing::Network;
use std::{
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
};

const HEADER: [u8; 2] = [2, 1];
const INTERNAL: [u8; 2] = [1, 2];
const FIXED: usize = 45;
const MAX_HOPS: u8 = 31;
const SCALE: u32 = 256;
const INFINITY: u32 = u32::MAX;
const MAX_INVERSE: u32 = 10_000_000 * SCALE;

/// The encoded components of the classic default metric, without attempting
/// to recover the original bandwidth lost to integer quantization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vector {
    delay: u32,
    inverse_bandwidth: u32,
}

impl From<Metric> for Vector {
    fn from(value: Metric) -> Self {
        Self {
            delay: value.delay() * SCALE,
            inverse_bandwidth: (10_000_000u32 / value.minimum_bandwidth()) * SCALE,
        }
    }
}

impl Vector {
    pub fn from_scaled(delay: u32, inverse_bandwidth: u32) -> Option<Self> {
        if delay == 0
            || !delay.is_multiple_of(SCALE)
            || !inverse_bandwidth.is_multiple_of(SCALE)
            || inverse_bandwidth > MAX_INVERSE
        {
            return None;
        }
        delay.checked_add(inverse_bandwidth)?;
        Some(Self {
            delay,
            inverse_bandwidth,
        })
    }

    pub fn distance(self) -> u32 {
        self.delay + self.inverse_bandwidth
    }

    pub fn scaled(self) -> (u32, u32) {
        (self.delay, self.inverse_bandwidth)
    }

    pub fn prepend(self, bandwidth_kbps: NonZeroU32, delay_tens_us: NonZeroU32) -> Option<Self> {
        let delay = self
            .delay
            .checked_add(delay_tens_us.get().checked_mul(SCALE)?)?;
        let inverse = self
            .inverse_bandwidth
            .max((10_000_000u32 / bandwidth_kbps) * SCALE);
        Self::from_scaled(delay, inverse)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteMetric {
    Reachable {
        vector: Vector,
        mtu: NonZeroU16,
        hops: u8,
    },
    Withdraw,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    pub network: Network,
    pub metric: RouteMetric,
}

/// One IPv4 INTERNAL_TYPE route, using the packet's source as next hop.
/// Bounded teaching profile; no external metrics, acknowledgment or RTP FSM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Update {
    pub asn: NonZeroU16,
    pub sequence: NonZeroU32,
    pub route: Advertisement,
}

impl Update {
    pub fn encode(self) -> Option<Vec<u8>> {
        let prefix = self.route.network.prefix();
        let size = usize::from(prefix.div_ceil(8));
        let mut bytes = vec![0; FIXED + size];
        bytes[..2].copy_from_slice(&HEADER);
        bytes[8..12].copy_from_slice(&self.sequence.get().to_be_bytes());
        bytes[18..20].copy_from_slice(&self.asn.get().to_be_bytes());
        bytes[20..22].copy_from_slice(&INTERNAL);
        let tlv_len = u16::try_from(bytes.len() - 20).ok()?;
        bytes[22..24].copy_from_slice(&tlv_len.to_be_bytes());
        let (delay, bandwidth, mtu, hops) = match self.route.metric {
            RouteMetric::Reachable { vector, mtu, hops } if hops <= MAX_HOPS => {
                (vector.delay, vector.inverse_bandwidth, mtu.get(), hops)
            }
            RouteMetric::Reachable { .. } => return None,
            RouteMetric::Withdraw => (INFINITY, 0, 0, 0),
        };
        bytes[28..32].copy_from_slice(&delay.to_be_bytes());
        bytes[32..36].copy_from_slice(&bandwidth.to_be_bytes());
        bytes[37..39].copy_from_slice(&mtu.to_be_bytes());
        bytes[39..44].copy_from_slice(&[hops, 255, 1, 0, 0]);
        bytes[44] = prefix;
        bytes[45..].copy_from_slice(&self.route.network.address().octets()[..size]);
        let sum = internet_checksum(&bytes);
        bytes[2..4].copy_from_slice(&sum.to_be_bytes());
        Some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if !(FIXED..=FIXED + 4).contains(&bytes.len())
            || bytes[..2] != HEADER
            || bytes[4..8] != [0; 4]
            || bytes[12..18] != [0; 6]
            || bytes[20..22] != INTERNAL
            || usize::from(u16::from_be_bytes(bytes[22..24].try_into().ok()?)) != bytes.len() - 20
            || bytes[24..28] != [0; 4]
            || bytes[36] != 0
            || bytes[40..44] != [255, 1, 0, 0]
            || internet_checksum(bytes) != 0
        {
            return None;
        }
        let prefix = bytes[44];
        let size = usize::from(prefix.div_ceil(8));
        if prefix > 32 || bytes.len() != FIXED + size {
            return None;
        }
        let mut addr = [0; 4];
        addr[..size].copy_from_slice(&bytes[45..]);
        let network = Network::new(Ipv4Addr::from(addr), prefix)?;
        let delay = u32::from_be_bytes(bytes[28..32].try_into().ok()?);
        let bandwidth = u32::from_be_bytes(bytes[32..36].try_into().ok()?);
        let mtu = u16::from_be_bytes(bytes[37..39].try_into().ok()?);
        let hops = bytes[39];
        let metric = match delay {
            INFINITY if bandwidth == 0 && mtu == 0 && hops == 0 => RouteMetric::Withdraw,
            INFINITY => return None,
            _ if hops <= MAX_HOPS => RouteMetric::Reachable {
                vector: Vector::from_scaled(delay, bandwidth)?,
                mtu: NonZeroU16::new(mtu)?,
                hops,
            },
            _ => return None,
        };
        Some(Self {
            asn: NonZeroU16::new(u16::from_be_bytes(bytes[18..20].try_into().ok()?))?,
            sequence: NonZeroU32::new(u32::from_be_bytes(bytes[8..12].try_into().ok()?))?,
            route: Advertisement { network, metric },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXPECTED: [u8; 48] = [
        2, 1, 0x9a, 0xe5, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 7, 1, 2, 0, 28, 0, 0, 0, 0,
        0, 0, 10, 0, 0, 0, 100, 0, 0, 5, 220, 0, 255, 1, 0, 0, 24, 192, 0, 2,
    ];

    fn example() -> Update {
        Update {
            asn: 7.try_into().unwrap(),
            sequence: 42.try_into().unwrap(),
            route: Advertisement {
                network: Network::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
                metric: RouteMetric::Reachable {
                    vector: Metric::connected(100_000.try_into().unwrap(), 10.try_into().unwrap())
                        .unwrap()
                        .into(),
                    mtu: 1500.try_into().unwrap(),
                    hops: 0,
                },
            },
        }
    }

    #[test]
    fn exact_single_classic_ipv4_route() {
        let update = example();
        assert_eq!(update.encode().unwrap(), EXPECTED);
        assert_eq!(Update::decode(&EXPECTED), Some(update));
        let RouteMetric::Reachable { vector, .. } = update.route.metric else {
            unreachable!()
        };
        assert_eq!(vector.scaled(), (2560, 25_600));
        let across_link = vector
            .prepend(1544.try_into().unwrap(), 2000.try_into().unwrap())
            .unwrap();
        assert_eq!(across_link.distance(), 2_172_416);
        assert!(
            vector
                .prepend(1.try_into().unwrap(), u32::MAX.try_into().unwrap())
                .is_none()
        );
    }

    #[test]
    fn variable_prefixes_and_canonical_withdrawals() {
        for (addr, prefix, size) in [
            ("0.0.0.0", 0, 0),
            ("192.0.2.128", 25, 4),
            ("192.0.2.2", 32, 4),
        ] {
            let mut update = example();
            update.route.network = Network::new(addr.parse().unwrap(), prefix).unwrap();
            for metric in [update.route.metric, RouteMetric::Withdraw] {
                update.route.metric = metric;
                let bytes = update.encode().unwrap();
                assert_eq!(bytes.len(), FIXED + size);
                assert_eq!(Update::decode(&bytes), Some(update));
            }
        }
        let mut update = example();
        let RouteMetric::Reachable { vector, mtu, .. } = update.route.metric else {
            unreachable!()
        };
        update.route.metric = RouteMetric::Reachable {
            vector,
            mtu,
            hops: 32,
        };
        assert!(update.encode().is_none());
    }

    #[test]
    fn malformed_fields_are_rejected_even_with_a_valid_checksum() {
        fn recheck(mut bytes: [u8; 48]) {
            bytes[2..4].fill(0);
            let sum = internet_checksum(&bytes);
            bytes[2..4].copy_from_slice(&sum.to_be_bytes());
            assert!(Update::decode(&bytes).is_none());
        }
        for size in 0..EXPECTED.len() {
            assert!(Update::decode(&EXPECTED[..size]).is_none());
        }
        assert!(Update::decode(&[EXPECTED.as_slice(), &[0]].concat()).is_none());
        for (index, bad) in [
            (0, 1),
            (1, 5),
            (7, 1),
            (11, 0),
            (15, 1),
            (17, 1),
            (19, 0),
            (21, 3),
            (23, 27),
            (27, 1),
            (31, 1),
            (35, 1),
            (36, 1),
            (39, 32),
            (40, 1),
            (43, 1),
            (44, 33),
            (44, 22),
        ] {
            let mut bytes = EXPECTED;
            bytes[index] = bad;
            recheck(bytes);
        }
        let mut bytes = EXPECTED;
        bytes[28..32].fill(255);
        recheck(bytes);
    }
}
