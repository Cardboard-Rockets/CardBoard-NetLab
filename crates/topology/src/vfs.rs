//! Device-local practice files. Keys are flat logical names, never host paths.
pub use crate::tftp::FileName;
use crate::tftp::{decode_hex, encode_hex};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, IgnoredAny, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

pub const MAX_FILES: usize = 8;
pub const MAX_FILE_BYTES: usize = 4 * 1024;
pub const MAX_STORED_BYTES: usize = 16 * 1024;
pub(crate) const MAX_PROJECT_STORAGE_COST: usize = 128 * 1024;
pub(crate) static EMPTY: Store = Store(BTreeMap::new());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Guest,
    Reader,
    Editor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Write {
    Create,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Permission,
    NotFound,
    AlreadyExists,
    FileTooLarge,
    Quota,
    ProjectQuota,
    UnsupportedDevice,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Store(BTreeMap<String, Vec<u8>>);

impl Store {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn storage_cost(&self) -> usize {
        // Charge for metadata too, even when a file is empty.
        self.0.values().map(|bytes| bytes.len() + 128).sum()
    }

    pub fn files(&self, role: Role) -> Result<impl ExactSizeIterator<Item = (&str, usize)>, Error> {
        if role == Role::Guest {
            return Err(Error::Permission);
        }
        Ok(self
            .0
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.len())))
    }

    pub fn read(&self, role: Role, name: FileName<'_>) -> Result<&[u8], Error> {
        if role == Role::Guest {
            return Err(Error::Permission);
        }
        self.0
            .get(name.as_str())
            .map(Vec::as_slice)
            .ok_or(Error::NotFound)
    }

    pub fn write(
        &mut self,
        role: Role,
        name: FileName<'_>,
        write: Write,
        bytes: Vec<u8>,
    ) -> Result<(), Error> {
        if role != Role::Editor {
            return Err(Error::Permission);
        }
        let existing = self.0.get(name.as_str());
        match (write, existing) {
            (Write::Create, Some(_)) => return Err(Error::AlreadyExists),
            (Write::Replace, None) => return Err(Error::NotFound),
            _ => {}
        }
        if bytes.len() > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        let used_before = self.0.values().map(Vec::len).sum::<usize>();
        let used_after = used_before - existing.map_or(0, Vec::len) + bytes.len();
        if used_after > MAX_STORED_BYTES || (existing.is_none() && self.0.len() >= MAX_FILES) {
            return Err(Error::Quota);
        }
        self.0.insert(name.as_str().to_owned(), bytes);
        Ok(())
    }

    pub fn remove(&mut self, role: Role, name: FileName<'_>) -> Result<Vec<u8>, Error> {
        if role != Role::Editor {
            return Err(Error::Permission);
        }
        self.0.remove(name.as_str()).ok_or(Error::NotFound)
    }
}

impl Serialize for Store {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|(name, bytes)| (name, encode_hex(bytes))))
    }
}

impl<'de> Deserialize<'de> for Store {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Files;

        impl<'de> Visitor<'de> for Files {
            type Value = Store;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded list of device filenames with lowercase hexadecimal data")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut encoded: A) -> Result<Store, A::Error> {
                let mut files = Store::default();
                for _ in 0..MAX_FILES {
                    let Some((name, data)) = encoded.next_element::<(String, String)>()? else {
                        return Ok(files);
                    };
                    let name = FileName::parse(&name)
                        .ok_or_else(|| de::Error::custom("invalid device filename"))?;
                    let bytes = decode_hex(&data, MAX_FILE_BYTES)
                        .ok_or_else(|| de::Error::custom("invalid device file data"))?;
                    files
                        .write(Role::Editor, name, Write::Create, bytes)
                        .map_err(|why| {
                            de::Error::custom(format!("invalid device file storage: {why:?}"))
                        })?;
                }
                if encoded.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("too many device files"));
                }
                Ok(files)
            }
        }

        deserializer.deserialize_seq(Files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> FileName<'_> {
        FileName::parse(s).unwrap()
    }

    #[test]
    fn codec_preserves_exact_bytes_and_sorts_names() {
        let input = r#"[["z.txt","ff000a"],["A.txt",""]]"#;
        let expected = r#"[["A.txt",""],["z.txt","ff000a"]]"#;
        let store: Store = serde_json::from_str(input).unwrap();
        assert_eq!(
            store.read(Role::Reader, name("z.txt")).unwrap(),
            [255, 0, 10]
        );
        assert_eq!(serde_json::to_string(&store).unwrap(), expected);
        assert_eq!(serde_json::from_str::<Store>(expected).unwrap(), store);
    }

    #[test]
    fn codec_rejects_invalid_names_data_duplicates_and_quotas() {
        for json in [
            r#"[["../wrong","00"]]"#,
            r#"[["wrong","FF"]]"#,
            r#"[["wrong","0"]]"#,
            r#"[["wrong","0g"]]"#,
            r#"[["a","00"],["a","ff"]]"#,
            r#"[["a","00","extra"]]"#,
        ] {
            assert!(serde_json::from_str::<Store>(json).is_err(), "{json}");
        }
        let encode = |count: usize, size: usize| {
            let payload = "ab".repeat(size);
            serde_json::to_string(
                &(0..count)
                    .map(|i| (i.to_string(), &payload))
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        assert!(serde_json::from_str::<Store>(&encode(MAX_FILES, 0)).is_ok());
        assert!(serde_json::from_str::<Store>(&encode(MAX_FILES + 1, 0)).is_err());
        assert!(serde_json::from_str::<Store>(&encode(1, MAX_FILE_BYTES + 1)).is_err());
        assert!(serde_json::from_str::<Store>(&encode(4, MAX_FILE_BYTES)).is_ok());
        assert!(serde_json::from_str::<Store>(&encode(5, MAX_FILE_BYTES)).is_err());
    }

    #[test]
    fn guest_has_no_listing_or_access_and_reader_cannot_write() {
        let mut store = Store::default();
        let n = name("readme.txt");
        let editor = Role::Editor;
        store
            .write(editor, n, Write::Create, b"hello".to_vec())
            .unwrap();
        assert_eq!(store.files(Role::Guest).err(), Some(Error::Permission));
        assert_eq!(
            store.read(Role::Guest, name("missing")),
            Err(Error::Permission)
        );
        assert_eq!(store.read(Role::Reader, n).unwrap(), b"hello");
        assert_eq!(
            store.files(Role::Reader).unwrap().collect::<Vec<_>>(),
            [("readme.txt", 5)]
        );
        for role in [Role::Guest, Role::Reader] {
            assert_eq!(
                store.write(role, n, Write::Replace, Vec::new()),
                Err(Error::Permission)
            );
            assert_eq!(store.remove(role, n), Err(Error::Permission));
        }
        assert_eq!(store.read(editor, n).unwrap(), b"hello");
    }

    #[test]
    fn file_count_and_aggregate_limits_never_partially_update_contents() {
        let mut store = Store::default();
        let editor = Role::Editor;
        for n in ["a", "b", "c", "d"] {
            store
                .write(editor, name(n), Write::Create, vec![9; MAX_FILE_BYTES])
                .unwrap();
        }
        let full = store.clone();
        assert_eq!(
            store.write(editor, name("x"), Write::Create, vec![1]),
            Err(Error::Quota)
        );
        assert_eq!(
            store.write(
                editor,
                name("a"),
                Write::Replace,
                vec![1; MAX_FILE_BYTES + 1]
            ),
            Err(Error::FileTooLarge)
        );
        assert_eq!(store, full);
        store
            .write(editor, name("a"), Write::Replace, Vec::new())
            .unwrap();
        for n in ["e", "f", "g", "h"] {
            store
                .write(editor, name(n), Write::Create, Vec::new())
                .unwrap();
        }
        assert_eq!(
            store.write(editor, name("x"), Write::Create, Vec::new()),
            Err(Error::Quota)
        );
        assert_eq!(
            store.write(editor, name("a"), Write::Create, Vec::new()),
            Err(Error::AlreadyExists)
        );
        assert_eq!(
            store.write(editor, name("x"), Write::Replace, Vec::new()),
            Err(Error::NotFound)
        );
        assert!(store.remove(editor, name("h")).is_ok());
        assert!(
            store
                .write(editor, name("x"), Write::Create, vec![3])
                .is_ok()
        );
    }

    #[test]
    fn logical_names_are_flat_and_a_separate_instance_does_not_share_files() {
        for path in [
            "",
            "..",
            "/tmp/file",
            r"C:\file",
            "a/b",
            "file:stream",
            "a%2Fb",
            "file name",
        ] {
            assert!(FileName::parse(path).is_none());
        }
        let mut left = Store::default();
        let right = Store::default();
        let file = name("Notes.txt");
        left.write(Role::Editor, file, Write::Create, vec![0, 42, 255])
            .unwrap();
        assert_eq!(right.read(Role::Reader, file), Err(Error::NotFound));
        assert_eq!(
            left.read(Role::Reader, name("notes.txt")),
            Err(Error::NotFound)
        );
        assert_eq!(left.remove(Role::Editor, file).unwrap(), [0, 42, 255]);
    }
}
