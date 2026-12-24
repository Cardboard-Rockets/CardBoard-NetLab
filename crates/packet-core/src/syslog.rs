//! Single-row lab messages using a restricted RFC 5424 header.
//! Encoding alone neither delivers a datagram nor contacts a collector.

pub const SERVER_PORT: u16 = 514;
pub const MAX_DATAGRAM: usize = 480;
const UTF8_BOM: &str = "\u{feff}";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    pub facility: u8,
    pub severity: u8,
    pub host: &'a str,
    pub app: &'a str,
    pub id: &'a str,
    pub text: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    Oversize,
    Header,
    Priority,
    Field,
    Body,
}

impl Message<'_> {
    pub fn encode(self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        let priority = self.facility * 8 + self.severity;
        let bom = if self.text.is_ascii() { "" } else { UTF8_BOM };
        let wire = format!(
            "<{priority}>1 - {} {} - {} - {bom}{}",
            self.host, self.app, self.id, self.text
        );
        if wire.len() > MAX_DATAGRAM {
            return Err(CodecError::Oversize);
        }
        Ok(wire.into_bytes())
    }

    fn validate(self) -> Result<(), CodecError> {
        if self.facility > 23 || self.severity > 7 {
            return Err(CodecError::Priority);
        }
        if !header_field(self.host, 255)
            || !header_field(self.app, 48)
            || !header_field(self.id, 32)
        {
            return Err(CodecError::Field);
        }
        if self.text.len() > MAX_DATAGRAM {
            return Err(CodecError::Oversize);
        }
        if self.text.is_empty()
            || self
                .text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{feff}' | '\u{2028}' | '\u{2029}'))
        {
            return Err(CodecError::Body);
        }
        Ok(())
    }
}

pub fn decode(bytes: &[u8]) -> Result<Message<'_>, CodecError> {
    if bytes.len() > MAX_DATAGRAM {
        return Err(CodecError::Oversize);
    }
    let wire = std::str::from_utf8(bytes).map_err(|_| CodecError::Body)?;
    let fields = wire.splitn(8, ' ').collect::<Vec<_>>();
    let [prefix, "-", host, app, "-", id, "-", body] = fields.as_slice() else {
        return Err(CodecError::Header);
    };
    let digits = prefix
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix(">1"))
        .ok_or(CodecError::Header)?;
    if digits.is_empty()
        || digits.len() > 3
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CodecError::Priority);
    }
    let priority: u8 = digits.parse().map_err(|_| CodecError::Priority)?;
    if priority > 191 {
        return Err(CodecError::Priority);
    }
    let text = if let Some(text) = body.strip_prefix(UTF8_BOM) {
        text
    } else if body.is_ascii() {
        body
    } else {
        return Err(CodecError::Body);
    };
    let message = Message {
        facility: priority / 8,
        severity: priority % 8,
        host,
        app,
        id,
        text,
    };
    message.validate()?;
    Ok(message)
}

fn header_field(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: Message<'static> = Message {
        facility: 16,
        severity: 5,
        host: "Transit",
        app: "NetLab",
        id: "LINK",
        text: "virtual port active",
    };

    #[test]
    fn exact_ascii_header_and_utf8_round_trip() {
        let wire = LAB.encode().unwrap();
        assert_eq!(
            wire,
            b"<133>1 - Transit NetLab - LINK - virtual port active"
        );
        assert_eq!(decode(&wire), Ok(LAB));
        let unicode = Message {
            text: "  Учебный порт активен  ",
            ..LAB
        };
        let wire = unicode.encode().unwrap();
        assert!(wire.windows(3).any(|w| w == UTF8_BOM.as_bytes()));
        assert_eq!(decode(&wire), Ok(unicode));
    }

    #[test]
    fn validates_priority_range_and_header_subset() {
        assert_eq!(decode(b"<0>1 - - - - - - sample").unwrap().facility, 0);
        let max = decode(b"<191>1 - - - - - - sample").unwrap();
        assert_eq!((max.facility, max.severity), (23, 7));
        for wire in [
            "<192>1 - H A - I - x",
            "<256>1 - H A - I - x",
            "<00>1 - H A - I - x",
            "<+1>1 - H A - I - x",
            "<>1 - H A - I - x",
        ] {
            assert_eq!(decode(wire.as_bytes()), Err(CodecError::Priority), "{wire}");
        }
        for wire in [
            "<1>2 - H A - I - x",
            "<1>1 2026-12-19T23:00:00Z H A - I - x",
            "<1>1 - H A 123 I - x",
            "<1>1 - H A - I [example] x",
            "<1>1 - H A - I -",
        ] {
            assert_eq!(decode(wire.as_bytes()), Err(CodecError::Header), "{wire}");
        }
        assert_eq!(
            Message {
                facility: 24,
                ..LAB
            }
            .encode(),
            Err(CodecError::Priority)
        );
        assert_eq!(
            Message { severity: 8, ..LAB }.encode(),
            Err(CodecError::Priority)
        );
    }

    #[test]
    fn validates_header_fields_and_single_row_body() {
        let app = "a".repeat(49);
        let host = "a".repeat(256);
        let id = "a".repeat(33);
        for bad in [
            Message { app: &app, ..LAB },
            Message { host: &host, ..LAB },
            Message { id: &id, ..LAB },
            Message {
                host: "host name",
                ..LAB
            },
            Message {
                host: "Имя", ..LAB
            },
            Message { id: "", ..LAB },
        ] {
            assert_eq!(bad.encode(), Err(CodecError::Field));
        }
        assert_eq!(decode(b"<1>1 -  A - I - x"), Err(CodecError::Field));
        for body in [
            "",
            "a\n b",
            "a\r b",
            "a\t b",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{feff}b",
        ] {
            assert_eq!(
                Message { text: body, ..LAB }.encode(),
                Err(CodecError::Body)
            );
        }
        assert_eq!(decode(b"<1>1 - H A - I - \xff"), Err(CodecError::Body));
        assert_eq!(
            decode("<1>1 - H A - I - Пример".as_bytes()),
            Err(CodecError::Body)
        );
        assert_eq!(decode(b"<1>1 - H A - I - x\ny"), Err(CodecError::Body));
    }

    #[test]
    fn bounds_wire_bytes_including_header_and_utf8_marker() {
        let prefix = LAB.encode().unwrap().len() - LAB.text.len();
        let body = "x".repeat(MAX_DATAGRAM - prefix);
        let complete = Message { text: &body, ..LAB }.encode().unwrap();
        assert_eq!(complete.len(), MAX_DATAGRAM);
        assert!(decode(&complete).is_ok());
        let long = format!("{body}x");
        assert_eq!(
            Message { text: &long, ..LAB }.encode(),
            Err(CodecError::Oversize)
        );
        let utf8 = format!("é{}", "x".repeat(MAX_DATAGRAM - prefix - 2));
        assert_eq!(
            Message { text: &utf8, ..LAB }.encode(),
            Err(CodecError::Oversize)
        );
        let mut too_long = complete;
        too_long.push(b'x');
        assert_eq!(decode(&too_long), Err(CodecError::Oversize));
    }
}

mod delivery;
pub use delivery::{Delivery, DeliveryError, Event, Outcome, send};
mod journal;
pub use journal::{Journal, MAX_JOURNAL_ROWS, MAX_ROWS_PER_SERVER};
