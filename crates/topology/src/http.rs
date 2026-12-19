//! Persisted static pages in the project only. Paths never name OS files.
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

pub const MAX_PAGE_BYTES: usize = 1200;
pub const MAX_WEB_FILES: usize = 8;
const MAX_PATH_BYTES: usize = 96;

/// A case-sensitive, ASCII, origin-form path with no traversal/escape syntax.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Path(String);

impl Path {
    pub fn parse(path: &str) -> Option<Self> {
        let segments = path.strip_prefix('/')?;
        if path.len() > MAX_PATH_BYTES
            || (!segments.is_empty()
                && !segments.split('/').all(|segment| {
                    !segment.is_empty()
                        && !matches!(segment, "." | "..")
                        && segment
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
                }))
        {
            return None;
        }
        Some(Self(path.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_html(&self) -> bool {
        self.0.ends_with(".html") || self.0.ends_with(".htm")
    }

    fn is_file(&self) -> bool {
        self.is_html() || self.0.ends_with(".txt")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileError {
    UnsupportedExtension,
    InvalidText,
    FileTooLarge,
    TooManyFiles,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Vfs(BTreeMap<Path, String>);

impl Vfs {
    pub fn get(&self, path: &Path) -> Option<&str> {
        if path.as_str() == "/" {
            self.0.get(&Path("/index.html".into())).map(String::as_str)
        } else {
            self.0.get(path).map(String::as_str)
        }
    }

    pub fn put(&mut self, path: Path, text: String) -> Result<(), FileError> {
        if !path.is_file() {
            return Err(FileError::UnsupportedExtension);
        }
        if text.len() > MAX_PAGE_BYTES {
            return Err(FileError::FileTooLarge);
        }
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        {
            return Err(FileError::InvalidText);
        }
        if self.0.len() >= MAX_WEB_FILES && !self.0.contains_key(&path) {
            return Err(FileError::TooManyFiles);
        }
        self.0.insert(path, text);
        Ok(())
    }

    pub fn remove(&mut self, path: &Path) -> Option<String> {
        self.0.remove(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Path, &str)> {
        self.0.iter().map(|(path, text)| (path, text.as_str()))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub files: Vfs,
}

impl Serialize for Vfs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter().map(|(path, text)| (path.as_str(), text)))
    }
}

impl<'de> Deserialize<'de> for Vfs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Files;
        impl<'de> Visitor<'de> for Files {
            type Value = Vfs;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("at most eight distinct virtual HTML/text files")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut encoded: A) -> Result<Vfs, A::Error> {
                let mut files = Vfs::default();
                while let Some((path, text)) = encoded.next_element::<(String, String)>()? {
                    let path =
                        Path::parse(&path).ok_or_else(|| de::Error::custom("invalid web path"))?;
                    if files.0.contains_key(&path) {
                        return Err(de::Error::custom("duplicate web file"));
                    }
                    files
                        .put(path, text)
                        .map_err(|why| de::Error::custom(format!("invalid web file: {why:?}")))?;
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

    #[test]
    fn vfs_isolated_paths_and_limits() {
        for rejected in [
            "file:///etc/hosts",
            "/../index.html",
            "/a/./b",
            "/a//b",
            "/a%2fb",
            "/a?b",
            "/a#b",
            "/a\\b",
            "index.html",
        ] {
            assert!(Path::parse(rejected).is_none());
        }
        let mut files = Vfs::default();
        for index in 0..MAX_WEB_FILES {
            files
                .put(
                    Path::parse(&format!("/{index}.txt")).unwrap(),
                    String::from("a"),
                )
                .unwrap();
        }
        let page = Path::parse("/index.html").unwrap();
        assert_eq!(
            files.put(page.clone(), String::new()),
            Err(FileError::TooManyFiles)
        );
        files.remove(&Path::parse("/0.txt").unwrap());
        assert_eq!(
            files.put(page.clone(), "я".repeat(MAX_PAGE_BYTES / 2 + 1)),
            Err(FileError::FileTooLarge)
        );
        assert_eq!(
            files.put(page.clone(), "\0".into()),
            Err(FileError::InvalidText)
        );
        assert_eq!(
            files.put(Path::parse("/").unwrap(), String::new()),
            Err(FileError::UnsupportedExtension)
        );
        files.put(page.clone(), "first".into()).unwrap();
        files.put(page, "second".into()).unwrap();
        assert_eq!(files.get(&Path::parse("/").unwrap()), Some("second"));
    }
}
