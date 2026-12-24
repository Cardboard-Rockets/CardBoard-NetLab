//! Offline TFTP octet packet subset (RFC 1350). Pure codec: virtual names
//! are flat identifiers. Neither decoding nor encoding opens files or sockets.
use std::str;

mod transfer;
pub use transfer::{Flight, Outcome, Phase, Report, Request, TransferError, download, upload};

pub const BLOCK_BYTES: usize = 512;
const MAX_NOTICE_BYTES: usize = 120;
#[cfg(test)]
use netlab_topology::tftp::MAX_NAME_BYTES;
pub use netlab_topology::tftp::{FileName, MAX_FILE_BYTES};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ErrorCode {
    Undefined = 0,
    NotFound = 1,
    AccessDenied = 2,
    DiskFull = 3,
    IllegalOperation = 4,
    UnknownTransfer = 5,
    AlreadyExists = 6,
    UnknownUser = 7,
}

impl TryFrom<u16> for ErrorCode {
    type Error = Error;

    fn try_from(value: u16) -> Result<Self, Error> {
        Ok(match value {
            0 => Self::Undefined,
            1 => Self::NotFound,
            2 => Self::AccessDenied,
            3 => Self::DiskFull,
            4 => Self::IllegalOperation,
            5 => Self::UnknownTransfer,
            6 => Self::AlreadyExists,
            7 => Self::UnknownUser,
            _ => return Err(Error::Unsupported),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message<'a> {
    Read(FileName<'a>),
    Write(FileName<'a>),
    Data { block: u16, bytes: &'a [u8] },
    Ack { block: u16 },
    Error { code: ErrorCode, notice: &'a str },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Unsupported,
    Value,
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn terminated(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let index = bytes
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(Error::Value)?;
    Ok((&bytes[..index], &bytes[index + 1..]))
}

fn notice_valid(text: &[u8]) -> bool {
    text.len() <= MAX_NOTICE_BYTES && text.iter().all(|&b| (b' '..=b'~').contains(&b))
}

impl<'a> Message<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(4..=BLOCK_BYTES + 4).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        let opcode = word(bytes);
        let body = &bytes[2..];
        match opcode {
            1 | 2 => {
                let (name, tail) = terminated(body)?;
                let name = FileName::parse(str::from_utf8(name).map_err(|_| Error::Value)?)
                    .ok_or(Error::Value)?;
                let (mode, remainder) = terminated(tail)?;
                if !mode.eq_ignore_ascii_case(b"octet") || !remainder.is_empty() {
                    return Err(Error::Unsupported);
                }
                Ok(if opcode == 1 {
                    Self::Read(name)
                } else {
                    Self::Write(name)
                })
            }
            3 => {
                let block = word(body);
                if block == 0 {
                    return Err(Error::Value);
                }
                Ok(Self::Data {
                    block,
                    bytes: &body[2..],
                })
            }
            4 if body.len() == 2 => Ok(Self::Ack { block: word(body) }),
            4 => Err(Error::Length),
            5 => {
                let code = ErrorCode::try_from(word(body))?;
                let (notice, remainder) = terminated(&body[2..])?;
                if !remainder.is_empty() || !notice_valid(notice) {
                    return Err(Error::Value);
                }
                Ok(Self::Error {
                    code,
                    notice: str::from_utf8(notice).map_err(|_| Error::Value)?,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }

    pub fn encode(self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Read(name) | Self::Write(name) => {
                out.extend([0, if matches!(self, Self::Read(_)) { 1 } else { 2 }]);
                out.extend_from_slice(name.as_str().as_bytes());
                out.extend_from_slice(b"\0octet\0");
            }
            Self::Data { block, bytes } => {
                if bytes.len() > BLOCK_BYTES {
                    return Err(Error::Length);
                }
                if block == 0 {
                    return Err(Error::Value);
                }
                out.extend([0, 3]);
                out.extend(block.to_be_bytes());
                out.extend(bytes);
            }
            Self::Ack { block } => {
                out.extend([0, 4]);
                out.extend(block.to_be_bytes());
            }
            Self::Error { code, notice } => {
                if !notice_valid(notice.as_bytes()) {
                    return Err(Error::Value);
                }
                out.extend([0, 5]);
                out.extend((code as u16).to_be_bytes());
                out.extend_from_slice(notice.as_bytes());
                out.push(0);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_packets_round_trip_with_deterministic_rfc_bytes() {
        let name = FileName::parse("lab-01.cfg").unwrap();
        for (packet, bytes) in [
            (Message::Read(name), b"\0\x01lab-01.cfg\0octet\0".as_slice()),
            (Message::Write(name), b"\0\x02lab-01.cfg\0octet\0"),
            (Message::Ack { block: 0 }, b"\0\x04\0\0"),
            (Message::Ack { block: 512 }, b"\0\x04\x02\0"),
            (
                Message::Data {
                    block: 1,
                    bytes: b"",
                },
                b"\0\x03\0\x01",
            ),
            (
                Message::Error {
                    code: ErrorCode::NotFound,
                    notice: "Not found",
                },
                b"\0\x05\0\x01Not found\0",
            ),
        ] {
            assert_eq!(Message::decode(bytes), Ok(packet));
            assert_eq!(packet.encode().unwrap(), bytes);
        }
        assert_eq!(
            Message::decode(b"\0\x01lab-01.cfg\0OctEt\0"),
            Ok(Message::Read(name))
        );
        let full = [255; BLOCK_BYTES];
        let packet = Message::Data {
            block: 2,
            bytes: &full,
        };
        let bytes = packet.encode().unwrap();
        assert_eq!(bytes.len(), 516);
        assert_eq!(Message::decode(&bytes), Ok(packet));
    }

    #[test]
    fn rejects_nonflat_names_unsupported_modes_and_invalid_lengths() {
        for name in [
            "",
            ".",
            "..",
            ".profile",
            "../lab.cfg",
            "a/b",
            "a\\b",
            "C:cfg",
            "a b",
            "данные",
            "a\0b",
        ] {
            assert_eq!(FileName::parse(name), None, "{name:?}");
        }
        assert!(FileName::parse(&"a".repeat(MAX_NAME_BYTES + 1)).is_none());
        for packet in [
            b"\0\x01../lab\0octet\0".as_slice(),
            b"\0\x01lab\0netascii\0",
            b"\0\x01lab\0octet",
            b"\0\x01lab\0octet\0blksize\0",
            b"\0\x03\0\0",
            b"\0\x04\0\x01\0",
            b"\0\x05\0\x01Missing",
            b"\0\x05\0\x01two\0strings\0",
            b"\0\x05\0\x08Unknown\0",
        ] {
            assert!(Message::decode(packet).is_err(), "{packet:?}");
        }
        let long = [0; BLOCK_BYTES + 1];
        assert_eq!(
            Message::Data {
                block: 1,
                bytes: &long
            }
            .encode(),
            Err(Error::Length)
        );
        assert_eq!(Message::decode(&[0; BLOCK_BYTES + 5]), Err(Error::Length));
    }
}
