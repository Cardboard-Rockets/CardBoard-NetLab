//! Bounded storage for the virtual TFTP server. Names are not OS paths.
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, IgnoredAny, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

pub const MAX_FILE_BYTES: usize = 16 * 1024;
pub const MAX_FILES: usize = 16;
pub const MAX_STORED_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PROJECT_TFTP_BYTES: usize = 256 * 1024;

pub const MAX_NAME_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FileName<'a>(&'a str);

impl<'a> FileName<'a> {
    pub fn parse(name: &'a str) -> Option<Self> {
        (name.len() <= MAX_NAME_BYTES
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'_')))
        .then_some(Self(name))
    }

    pub fn as_str(self) -> &'a str {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileError {
    AlreadyExists,
    TooLarge,
    StorageFull,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Store(BTreeMap<String, Vec<u8>>);

impl Store {
    pub fn get(&self, name: FileName<'_>) -> Option<&[u8]> {
        self.0.get(name.as_str()).map(Vec::as_slice)
    }

    pub fn check_insert(&self, name: FileName<'_>, size: usize) -> Result<(), FileError> {
        if self.0.contains_key(name.as_str()) {
            return Err(FileError::AlreadyExists);
        }
        if size > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        if self.0.len() >= MAX_FILES || self.total_bytes() + size > MAX_STORED_BYTES {
            return Err(FileError::StorageFull);
        }
        Ok(())
    }

    pub fn insert(&mut self, name: FileName<'_>, bytes: Vec<u8>) -> Result<(), FileError> {
        self.check_insert(name, bytes.len())?;
        self.0.insert(name.as_str().to_owned(), bytes);
        Ok(())
    }

    pub fn remove(&mut self, name: FileName<'_>) -> Option<Vec<u8>> {
        self.0.remove(name.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (FileName<'_>, &[u8])> {
        self.0
            .iter()
            .map(|(name, data)| (FileName(name), data.as_slice()))
    }

    pub fn total_bytes(&self) -> usize {
        self.0.values().map(Vec::len).sum()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub allow_writes: bool,
    pub files: Store,
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}

pub(crate) fn decode_hex(s: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let (pairs, extra) = s.as_bytes().as_chunks::<2>();
    if !extra.is_empty() || pairs.len() > max_bytes {
        return None;
    }
    let nibble = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    pairs
        .iter()
        .map(|&[a, b]| Some(nibble(a)? << 4 | nibble(b)?))
        .collect()
}

impl Serialize for Store {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.iter()
                .map(|(name, data)| (name.as_str(), encode_hex(data))),
        )
    }
}

impl<'de> Deserialize<'de> for Store {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Files;
        impl<'de> Visitor<'de> for Files {
            type Value = Store;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded list of flat TFTP names with lowercase hexadecimal data")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut encoded: A) -> Result<Store, A::Error> {
                let mut files = Store::default();
                for _ in 0..MAX_FILES {
                    let Some((name, data)) = encoded.next_element::<(String, String)>()? else {
                        return Ok(files);
                    };
                    let name = FileName::parse(&name)
                        .ok_or_else(|| de::Error::custom("invalid TFTP name"))?;
                    let bytes = decode_hex(&data, MAX_FILE_BYTES)
                        .ok_or_else(|| de::Error::custom("invalid TFTP data"))?;
                    files.insert(name, bytes).map_err(|why| {
                        de::Error::custom(format!("invalid TFTP storage: {why:?}"))
                    })?;
                }
                if encoded.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("too many TFTP files"));
                }
                Ok(files)
            }
        }
        deserializer.deserialize_seq(Files)
    }
}
