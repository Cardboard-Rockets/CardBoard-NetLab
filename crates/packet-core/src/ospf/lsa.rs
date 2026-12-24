//! Common LSA header constants and ordinary Fletcher checksum.
pub(super) const LS_CHECK: usize = 16;
pub const MAX_AGE: u16 = 3600;
pub const INITIAL_SEQUENCE: i32 = i32::MIN + 1;

fn fletcher(bytes: &[u8]) -> (i32, i32) {
    bytes.iter().fold((0, 0), |(c0, c1), byte| {
        let c0 = (c0 + i32::from(*byte)) % 255;
        (c0, (c1 + c0) % 255)
    })
}

pub(super) fn checksum(lsa: &[u8]) -> [u8; 2] {
    // At encoding the checksum bytes are zero. The first two bytes (LS age)
    // are not covered, as they change independently when an LSA is forwarded.
    let (a, b) = fletcher(&lsa[2..]);
    let factor = (lsa.len() - LS_CHECK - 1) as i32;
    let field_byte = |n: i32| ((n - 1).rem_euclid(255) + 1) as u8;
    let x = field_byte(factor * a - b);
    [x, field_byte(-a - i32::from(x))]
}

pub(super) fn valid_checksum(lsa: &[u8]) -> bool {
    lsa[LS_CHECK..LS_CHECK + 2] != [0, 0] && fletcher(&lsa[2..]) == (0, 0)
}
