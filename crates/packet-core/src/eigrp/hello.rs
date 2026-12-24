use crate::wire::internet_checksum;
use std::num::NonZeroU16;

const KIND: [u8; 2] = [2, 5];
const PARAMETER: [u8; 4] = [0, 1, 0, 12];
const DEFAULT_K: [u8; 6] = [1, 0, 1, 0, 0, 0];

/// One normal Hello with the classic default K values (RFC 7868 §6.5,
/// §6.7.1). TLV extensions and graceful shutdown are outside this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hello {
    pub asn: NonZeroU16,
    pub hold_seconds: NonZeroU16,
}

impl Hello {
    pub const BYTES: usize = 32;

    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[..2].copy_from_slice(&KIND);
        bytes[18..20].copy_from_slice(&self.asn.get().to_be_bytes());
        bytes[20..24].copy_from_slice(&PARAMETER);
        bytes[24..30].copy_from_slice(&DEFAULT_K);
        bytes[30..].copy_from_slice(&self.hold_seconds.get().to_be_bytes());
        let sum = internet_checksum(&bytes);
        bytes[2..4].copy_from_slice(&sum.to_be_bytes());
        bytes
    }

    /// Rejects anything outside the supported Hello shape. In particular,
    /// acknowledgments must not be interpreted as neighbor announcements.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Self::BYTES] = bytes.try_into().ok()?;
        if bytes[..2] != KIND
            || bytes[4..18] != [0; 14]
            || bytes[20..24] != PARAMETER
            || bytes[24..30] != DEFAULT_K
            || internet_checksum(bytes) != 0
        {
            return None;
        }
        Some(Self {
            asn: NonZeroU16::new(u16::from_be_bytes([bytes[18], bytes[19]]))?,
            hold_seconds: NonZeroU16::new(u16::from_be_bytes([bytes[30], bytes[31]]))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXPECTED: [u8; 32] = [
        2, 5, 0xfb, 0xd7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 1, 0, 12, 1, 0, 1, 0,
        0, 0, 0, 15,
    ];

    #[test]
    fn exact_parameters_and_internet_checksum() {
        let hello = Hello {
            asn: 7.try_into().unwrap(),
            hold_seconds: 15.try_into().unwrap(),
        };
        assert_eq!(hello.encode(), EXPECTED);
        assert_eq!(Hello::decode(&EXPECTED), Some(hello));
    }

    #[test]
    fn rejects_truncation_corruption_and_unsupported_headers() {
        for size in 0..EXPECTED.len() {
            assert_eq!(Hello::decode(&EXPECTED[..size]), None);
        }
        assert_eq!(Hello::decode(&[EXPECTED.as_slice(), &[0]].concat()), None);
        for (index, value) in [
            (0, 1),
            (1, 1),
            (7, 1),
            (11, 1),
            (15, 1),
            (17, 1),
            (19, 0),
            (21, 2),
            (23, 10),
            (24, 2),
            (29, 1),
            (31, 0),
        ] {
            let mut mutated = EXPECTED;
            mutated[index] = value;
            assert_eq!(Hello::decode(&mutated), None);
            mutated[2..4].fill(0);
            let sum = internet_checksum(&mutated);
            mutated[2..4].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(Hello::decode(&mutated), None);
        }
    }
}
