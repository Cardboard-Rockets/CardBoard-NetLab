//! Offline, single-era NTPv4 client/server packet subset (RFC 5905).
//! These functions never read or adjust a system clock or open a socket.

use std::num::NonZeroU64;

mod exchange;
pub use exchange::{Exchange, ExchangeError, Query, query};

pub const PORT: u16 = 123;
pub const HEADER_BYTES: usize = 48;
const CLIENT: u8 = 3;
const SERVER: u8 = 4;
const VERSION: u8 = 4;
const FRACTION_BITS: u32 = 32;

/// A nonzero unsigned 32.32 timestamp in the simulator's single NTP era.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Stamp(NonZeroU64);

impl Stamp {
    pub const fn from_parts(seconds: u32, fraction: u32) -> Option<Self> {
        Self::from_bits(((seconds as u64) << FRACTION_BITS) | fraction as u64)
    }

    pub const fn from_bits(bits: u64) -> Option<Self> {
        match NonZeroU64::new(bits) {
            Some(nonzero) => Some(Self(nonzero)),
            None => None,
        }
    }

    pub const fn bits(self) -> u64 {
        self.0.get()
    }

    fn since(self, earlier: Self) -> i128 {
        i128::from(self.bits()) - i128::from(earlier.bits())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub sent: Stamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    pub origin: Stamp,
    pub received: Stamp,
    pub sent: Stamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Server clock minus client clock, in signed 2^-32 seconds.
    pub offset_units: i128,
    /// Round trip excluding time spent at the server, in 2^-32 seconds.
    pub delay_units: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Header,
    Unsynchronized,
    Timestamp,
    Origin,
    Timeline,
}

fn header(bytes: &[u8], mode: u8) -> Result<&[u8; HEADER_BYTES], Error> {
    let bytes: &[u8; HEADER_BYTES] = bytes.try_into().map_err(|_| Error::Length)?;
    if bytes[0] & 0x07 != mode || (bytes[0] >> 3) & 0x07 != VERSION {
        return Err(Error::Header);
    }
    Ok(bytes)
}

fn stamp(bytes: &[u8; HEADER_BYTES], index: usize) -> Result<Stamp, Error> {
    let mut field = [0; 8];
    field.copy_from_slice(&bytes[index..index + 8]);
    Stamp::from_bits(u64::from_be_bytes(field)).ok_or(Error::Timestamp)
}

impl Request {
    pub fn encode(self) -> [u8; HEADER_BYTES] {
        let mut bytes = [0; HEADER_BYTES];
        bytes[0] = (VERSION << 3) | CLIENT;
        bytes[40..48].copy_from_slice(&self.sent.bits().to_be_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = header(bytes, CLIENT)?;
        Ok(Self {
            sent: stamp(bytes, 40)?,
        })
    }
}

impl Reply {
    /// Generate a response from the lab's local reference clock. The
    /// simulated server has a single reference source (stratum 1).
    pub fn encode(self) -> Result<[u8; HEADER_BYTES], Error> {
        if self.sent < self.received {
            return Err(Error::Timeline);
        }
        let mut bytes = [0; HEADER_BYTES];
        bytes[0] = (VERSION << 3) | SERVER;
        bytes[1] = 1;
        bytes[2] = 4;
        bytes[3] = (-13_i8) as u8; // 122 µs, conservatively rounded from one 100 µs tick
        bytes[12..16].copy_from_slice(b"LAB\0");
        bytes[16..24].copy_from_slice(&self.received.bits().to_be_bytes());
        bytes[24..32].copy_from_slice(&self.origin.bits().to_be_bytes());
        bytes[32..40].copy_from_slice(&self.received.bits().to_be_bytes());
        bytes[40..48].copy_from_slice(&self.sent.bits().to_be_bytes());
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = header(bytes, SERVER)?;
        if bytes[0] >> 6 == 3 || !(1..=15).contains(&bytes[1]) {
            return Err(Error::Unsynchronized);
        }
        let reply = Self {
            origin: stamp(bytes, 24)?,
            received: stamp(bytes, 32)?,
            sent: stamp(bytes, 40)?,
        };
        if reply.sent < reply.received {
            return Err(Error::Timeline);
        }
        Ok(reply)
    }

    /// Use the actual receive timestamp from the caller's virtual clock.
    /// The lab models equal clock rates without era wrap and rounds a
    /// half-unit offset toward zero. It does not discipline a clock.
    pub fn sample(self, request: Request, arrival: Stamp) -> Result<Sample, Error> {
        if self.origin != request.sent {
            return Err(Error::Origin);
        }
        if arrival < request.sent || self.sent < self.received {
            return Err(Error::Timeline);
        }
        let delay = arrival.since(request.sent) - self.sent.since(self.received);
        Ok(Sample {
            offset_units: (self.received.since(request.sent) + self.sent.since(arrival)) / 2,
            delay_units: u64::try_from(delay).map_err(|_| Error::Timeline)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quarter(ticks: u32) -> Stamp {
        Stamp::from_parts(ticks / 4, (ticks % 4) << 30).unwrap()
    }

    #[test]
    fn header_round_trips_network_byte_order_and_echoes_origin() {
        let request = Request { sent: quarter(5) };
        let bytes = request.encode();
        assert_eq!(bytes[0], 0x23);
        assert!(bytes[1..40].iter().all(|&b| b == 0));
        assert_eq!(&bytes[40..], &[0, 0, 0, 1, 0x40, 0, 0, 0]);
        assert_eq!(Request::decode(&bytes), Ok(request));
        let reply = Reply {
            origin: request.sent,
            received: quarter(9),
            sent: quarter(10),
        };
        let bytes = reply.encode().unwrap();
        assert_eq!(&bytes[..2], &[0x24, 1]);
        assert_eq!(&bytes[24..32], &request.encode()[40..48]);
        assert_eq!(Reply::decode(&bytes), Ok(reply));
    }

    #[test]
    fn offset_and_round_trip_exclude_server_processing() {
        let request = Request { sent: quarter(80) };
        for (server_receive, server_send, expected_offset) in [(87, 89, 5), (77, 79, -5)] {
            let reply = Reply {
                origin: request.sent,
                received: quarter(server_receive),
                sent: quarter(server_send),
            };
            assert_eq!(
                reply.sample(request, quarter(86)),
                Ok(Sample {
                    offset_units: expected_offset * (1_i128 << 30),
                    delay_units: 1_u64 << 32,
                })
            );
        }
    }

    #[test]
    fn rejects_wrong_size_mode_version_clock_state_and_zero_fields() {
        let request = Request { sent: quarter(5) };
        let reply = Reply {
            origin: request.sent,
            received: quarter(9),
            sent: quarter(10),
        };
        let valid = reply.encode().unwrap();
        assert_eq!(Reply::decode(&valid[..47]), Err(Error::Length));
        assert_eq!(Reply::decode(&[0; 49]), Err(Error::Length));
        assert_eq!(Reply::decode(&request.encode()), Err(Error::Header));
        assert_eq!(Request::decode(&valid), Err(Error::Header));
        let mut bad = valid;
        bad[0] = 0x1c;
        assert_eq!(Reply::decode(&bad), Err(Error::Header));
        bad = valid;
        bad[0] |= 0xc0;
        assert_eq!(Reply::decode(&bad), Err(Error::Unsynchronized));
        for stratum in [0, 16, 255] {
            bad = valid;
            bad[1] = stratum;
            assert_eq!(Reply::decode(&bad), Err(Error::Unsynchronized));
        }
        for index in [24, 32, 40] {
            bad = valid;
            bad[index..index + 8].fill(0);
            assert_eq!(Reply::decode(&bad), Err(Error::Timestamp));
        }
        let mut bad_request = request.encode();
        bad_request[40..48].fill(0);
        assert_eq!(Request::decode(&bad_request), Err(Error::Timestamp));
    }

    #[test]
    fn rejects_unmatched_requests_and_impossible_intervals() {
        let request = Request { sent: quarter(10) };
        let reply = Reply {
            origin: request.sent,
            received: quarter(20),
            sent: quarter(24),
        };
        let wrong = Request { sent: quarter(9) };
        assert_eq!(reply.sample(wrong, quarter(24)), Err(Error::Origin));
        for arrival in [quarter(9), quarter(13)] {
            assert_eq!(reply.sample(request, arrival), Err(Error::Timeline));
        }
        let backwards = Reply {
            sent: quarter(19),
            ..reply
        };
        assert_eq!(backwards.encode(), Err(Error::Timeline));
        let mut bytes = reply.encode().unwrap();
        bytes[40..].copy_from_slice(&backwards.sent.bits().to_be_bytes());
        assert_eq!(Reply::decode(&bytes), Err(Error::Timeline));
    }

    #[test]
    fn same_era_edges_do_not_overflow_unsigned_wire_words() {
        let request = Request {
            sent: Stamp::from_bits(1).unwrap(),
        };
        let end = Stamp::from_bits(u64::MAX).unwrap();
        let reply = Reply {
            origin: request.sent,
            received: end,
            sent: end,
        };
        assert_eq!(
            reply.sample(request, request.sent),
            Ok(Sample {
                offset_units: i128::from(u64::MAX) - 1,
                delay_units: 0,
            })
        );
        assert_eq!(Stamp::from_parts(0, 0), None);
        assert_eq!(Stamp::from_parts(u32::MAX, u32::MAX), Some(end));
    }
}
