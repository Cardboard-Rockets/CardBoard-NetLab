//! Independent flat storage for the offline FTP lab.
use crate::tftp;
pub use crate::tftp::{FileError, FileName};
use serde::{Deserialize, Deserializer, Serialize, de};

pub const MAX_FILE_BYTES: usize = 1024;
pub const MAX_FILES: usize = 8;
pub(crate) const MAX_PROJECT_FTP_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Store(tftp::Store);

impl Store {
    pub fn get(&self, name: FileName<'_>) -> Option<&[u8]> {
        self.0.get(name)
    }

    pub fn check_insert(&self, name: FileName<'_>, size: usize) -> Result<(), FileError> {
        if self.get(name).is_some() {
            return Err(FileError::AlreadyExists);
        }
        if size > MAX_FILE_BYTES {
            return Err(FileError::TooLarge);
        }
        if self.iter().count() >= MAX_FILES {
            return Err(FileError::StorageFull);
        }
        Ok(())
    }

    pub fn insert(&mut self, name: FileName<'_>, bytes: Vec<u8>) -> Result<(), FileError> {
        self.check_insert(name, bytes.len())?;
        self.0.insert(name, bytes)
    }

    pub fn remove(&mut self, name: FileName<'_>) -> Option<Vec<u8>> {
        self.0.remove(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (FileName<'_>, &[u8])> {
        self.0.iter()
    }

    pub fn total_bytes(&self) -> usize {
        self.0.total_bytes()
    }
}

impl<'de> Deserialize<'de> for Store {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let files = tftp::Store::deserialize(deserializer)?;
        if files.iter().count() > MAX_FILES
            || files.iter().any(|(_, bytes)| bytes.len() > MAX_FILE_BYTES)
        {
            return Err(de::Error::custom(
                "FTP file size or count exceeds the lab limit",
            ));
        }
        Ok(Self(files))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub allow_reader: bool,
    pub allow_writer: bool,
    pub files: Store,
}
