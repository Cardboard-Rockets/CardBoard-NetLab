//! Persisted static web files. Paths and contents belong exclusively to the
//! virtual Server's VFS; they are never interpreted as host filesystem paths.
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, sync::Arc};

pub const MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_WEB_FILES: usize = 256;
pub const MAX_SERVER_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_PROJECT_HTTP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_PATH_BYTES: usize = 240;

/// Canonical origin-form ASCII URI path. UTF-8 filenames and spaces are
/// percent-encoded exactly once; encoded separators, control bytes and
/// either literal or decoded traversal segments are rejected.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Path(String);

fn safe_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment != b"."
        && segment != b".."
        && std::str::from_utf8(segment).is_ok_and(|text| {
            !text
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
        })
}
fn encode_segment(segment: &[u8], out: &mut String) {
    use std::fmt::Write;
    for &byte in segment {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}
fn decode_segment(segment: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let raw = segment.as_bytes();
    let mut at = 0;
    while at < raw.len() {
        if raw[at] == b'%' {
            let hex = std::str::from_utf8(raw.get(at + 1..at + 3)?).ok()?;
            if !hex.bytes().all(|ch| ch.is_ascii_hexdigit()) {
                return None;
            }
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            // Literal ?/# delimit the URL, not a filename. Percent-encoded
            // forms can name virtual files without becoming query/fragment.
            if matches!(raw[at], b'?' | b'#') {
                return None;
            }
            bytes.push(raw[at]);
            at += 1;
        }
    }
    safe_segment(&bytes).then_some(bytes)
}

impl Path {
    pub fn parse(path: &str) -> Option<Self> {
        if path.len() > MAX_PATH_BYTES * 4 {
            return None;
        }
        let segments = path.strip_prefix('/')?;
        if segments.is_empty() {
            return Some(Self("/".into()));
        }
        let directory = segments.ends_with('/');
        let segments = segments.strip_suffix('/').unwrap_or(segments);
        let mut canonical = String::new();
        for segment in segments.split('/') {
            let bytes = decode_segment(segment)?;
            canonical.push('/');
            encode_segment(&bytes, &mut canonical);
            if canonical.len() > MAX_PATH_BYTES {
                return None;
            }
        }
        if directory {
            canonical.push('/');
        }
        (canonical.len() <= MAX_PATH_BYTES).then_some(Self(canonical))
    }

    /// Convert a user-selected filesystem-relative name to a virtual path.
    /// The caller still opens only the originally selected local file;
    /// this function interprets no host path or percent escape.
    pub fn from_relative_filename(relative: &str) -> Option<Self> {
        if relative.len() > MAX_PATH_BYTES * 4 {
            return None;
        }
        let mut canonical = String::new();
        for segment in relative.split('/') {
            if !safe_segment(segment.as_bytes()) {
                return None;
            }
            canonical.push('/');
            encode_segment(segment.as_bytes(), &mut canonical);
            if canonical.len() > MAX_PATH_BYTES {
                return None;
            }
        }
        Some(Self(canonical))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_html(&self) -> bool {
        self.content_type() == "text/html"
    }

    pub fn content_type(&self) -> &'static str {
        if self.0.ends_with('/') {
            return "text/html";
        }
        let suffix = self
            .0
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase());
        match suffix.as_deref() {
            Some("html" | "htm") => "text/html",
            Some("css") => "text/css",
            Some("txt" | "md" | "log") => "text/plain",
            Some("js" | "mjs") => "application/javascript",
            Some("json") => "application/json",
            Some("xml") => "application/xml",
            Some("svg") => "image/svg+xml",
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("gif") => "image/gif",
            Some("webp") => "image/webp",
            Some("bmp") => "image/bmp",
            Some("ico") => "image/x-icon",
            Some("wav") => "audio/wav",
            Some("mp3") => "audio/mpeg",
            Some("ogg") => "audio/ogg",
            Some("m4a" | "aac") => "audio/mp4",
            Some("flac") => "audio/flac",
            Some("mp4") => "video/mp4",
            Some("webm") => "video/webm",
            Some("pdf") => "application/pdf",
            Some("zip") => "application/zip",
            Some("woff") => "font/woff",
            Some("woff2") => "font/woff2",
            _ => "application/octet-stream",
        }
    }

    /// Resolve a virtual same-origin reference against a page or stylesheet.
    /// Dot segments may navigate within the virtual root only.
    pub fn resolve_relative(&self, reference: &str) -> Option<Self> {
        let reference = reference.trim();
        if reference.is_empty()
            || reference.starts_with("//")
            || reference.contains([':', '\\', '?', '#'])
        {
            return None;
        }
        let mut segments: Vec<&str> = if reference.starts_with('/') {
            Vec::new()
        } else {
            let mut base: Vec<_> = self.0.trim_start_matches('/').split('/').collect();
            base.pop();
            base
        };
        for part in reference.trim_start_matches('/').split('/') {
            match part {
                "" | "." => continue,
                ".." => {
                    segments.pop()?;
                }
                value => segments.push(value),
            }
        }
        let mut path = format!("/{}", segments.join("/"));
        if reference.ends_with('/') && !path.ends_with('/') {
            path.push('/');
        }
        Self::parse(&path)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileError {
    UnsupportedExtension, // root is a directory, not a file
    InvalidText,
    FileTooLarge,
    TooManyFiles,
    StorageFull,
}

fn acceptable_text(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
}

/// Immutable shared bytes keep project/undo snapshots inexpensive even when
/// several contain the same large image or sound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Asset {
    bytes: Arc<[u8]>,
    text: bool,
}
impl Asset {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn text(&self) -> Option<&str> {
        self.text
            .then(|| std::str::from_utf8(&self.bytes).ok())
            .flatten()
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Vfs(BTreeMap<Path, Asset>);

impl Vfs {
    pub fn asset(&self, path: &Path) -> Option<&Asset> {
        if path.as_str().ends_with('/') {
            self.0.get(&Path(format!("{}index.html", path.as_str())))
        } else {
            self.0.get(path)
        }
    }
    /// Backward-compatible text accessor used by existing example labs.
    pub fn get(&self, path: &Path) -> Option<&str> {
        self.asset(path)?.text()
    }

    pub fn total_bytes(&self) -> usize {
        self.0.values().map(Asset::len).sum()
    }

    pub fn put(&mut self, path: Path, text: String) -> Result<(), FileError> {
        if !acceptable_text(&text) {
            return Err(FileError::InvalidText);
        }
        self.insert(path, text.into_bytes(), true)
    }

    pub fn put_bytes(&mut self, path: Path, bytes: Vec<u8>) -> Result<(), FileError> {
        let text = std::str::from_utf8(&bytes).is_ok_and(acceptable_text);
        self.insert(path, bytes, text)
    }

    fn insert(&mut self, path: Path, bytes: Vec<u8>, text: bool) -> Result<(), FileError> {
        if path.as_str().ends_with('/') {
            return Err(FileError::UnsupportedExtension);
        }
        if bytes.len() > MAX_PAGE_BYTES {
            return Err(FileError::FileTooLarge);
        }
        let previous = self.0.get(&path);
        if self.0.len() >= MAX_WEB_FILES && previous.is_none() {
            return Err(FileError::TooManyFiles);
        }
        if self
            .total_bytes()
            .saturating_sub(previous.map_or(0, Asset::len))
            + bytes.len()
            > MAX_SERVER_BYTES
        {
            return Err(FileError::StorageFull);
        }
        self.0.insert(
            path,
            Asset {
                bytes: bytes.into(),
                text,
            },
        );
        Ok(())
    }

    pub fn remove(&mut self, path: &Path) -> Option<Asset> {
        self.0.remove(path)
    }
    pub fn entries(&self) -> impl Iterator<Item = (&Path, &Asset)> {
        self.0.iter()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Path, &str)> {
        self.entries()
            .filter_map(|(path, asset)| Some((path, asset.text()?)))
    }

    /// Historical HTTP feature readers support only 8 small HTML/TXT files.
    pub fn requires_assets_feature(&self) -> bool {
        self.0.len() > 8
            || self.entries().any(|(path, asset)| {
                asset.text().is_none()
                    || path.0.contains(['%', '~'])
                    || path.0.len() > 96
                    || asset.len() > 1200
                    || !(path.is_html() || path.0.ends_with(".txt"))
            })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub files: Vfs,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BinaryFile {
    bytes_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredFile {
    Text(String), // exact legacy archive spelling
    Binary(BinaryFile),
}

impl Serialize for Vfs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.entries().map(|(path, asset)| {
            let stored = asset.text().map_or_else(
                || {
                    StoredFile::Binary(BinaryFile {
                        bytes_hex: crate::tftp::encode_hex(asset.bytes()),
                    })
                },
                |text| StoredFile::Text(text.to_owned()),
            );
            (path.as_str(), stored)
        }))
    }
}

impl<'de> Deserialize<'de> for Vfs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Files;
        impl<'de> Visitor<'de> for Files {
            type Value = Vfs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded distinct virtual web files")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut encoded: A) -> Result<Vfs, A::Error> {
                let mut files = Vfs::default();
                while let Some((path, stored)) = encoded.next_element::<(String, StoredFile)>()? {
                    let path =
                        Path::parse(&path).ok_or_else(|| de::Error::custom("invalid web path"))?;
                    if files.0.contains_key(&path) {
                        return Err(de::Error::custom("duplicate web file"));
                    }
                    match stored {
                        StoredFile::Text(text) => files.put(path, text),
                        StoredFile::Binary(binary) => {
                            let bytes = crate::tftp::decode_hex(&binary.bytes_hex, MAX_PAGE_BYTES)
                                .ok_or_else(|| de::Error::custom("invalid web asset bytes"))?;
                            // Preserve explicit binary spelling, even if the bytes
                            // happen to be valid UTF-8.
                            files.insert(path, bytes, false)
                        }
                    }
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
    fn vfs_isolated_paths_relative_links_and_limits() {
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
        let base = Path::parse("/pages/index.html").unwrap();
        assert_eq!(
            base.resolve_relative("../assets/a.png").unwrap().as_str(),
            "/assets/a.png"
        );
        for bad in [
            "../../etc/passwd",
            "file:///etc/passwd",
            "//outside.invalid/a",
            "https://outside.invalid/a",
        ] {
            assert!(base.resolve_relative(bad).is_none(), "{bad}");
        }
        let unicode = Path::from_relative_filename("assets/Фото 1.png").unwrap();
        assert_eq!(unicode.as_str(), "/assets/%D0%A4%D0%BE%D1%82%D0%BE%201.png");
        assert_eq!(Path::parse("/assets/Фото 1.png"), Some(unicode.clone()));
        assert_eq!(Path::parse(unicode.as_str()), Some(unicode));
        for unsafe_path in ["/%2e%2e/x", "/a%5Cb", "/a%00b", "/a%2fb"] {
            assert!(Path::parse(unsafe_path).is_none());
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
        files.remove(&Path::parse("/1.txt").unwrap());
        files
            .put(Path::parse("/docs/index.html").unwrap(), "nested".into())
            .unwrap();
        assert_eq!(files.get(&Path::parse("/docs/").unwrap()), Some("nested"));
        assert_eq!(
            base.resolve_relative("../docs/").unwrap().as_str(),
            "/docs/"
        );
    }

    #[test]
    fn binary_and_large_text_are_lossless_and_old_text_shape_stays_compatible() {
        let mut files = Vfs::default();
        let image = Path::parse("/assets/logo.png").unwrap();
        files
            .put_bytes(image.clone(), vec![0, 255, 1, 128])
            .unwrap();
        let css = Path::parse("/site.css").unwrap();
        let text = "/* CSS */\n".repeat(400);
        files.put(css.clone(), text.clone()).unwrap();
        assert_eq!(files.asset(&image).unwrap().bytes(), &[0, 255, 1, 128]);
        assert_eq!(files.get(&css), Some(text.as_str()));
        assert!(files.requires_assets_feature());
        assert_eq!(image.content_type(), "image/png");
        let encoded = serde_json::to_string(&files).unwrap();
        assert!(encoded.contains("bytes_hex"));
        assert_eq!(serde_json::from_str::<Vfs>(&encoded).unwrap(), files);
        let old = r#"[["/index.html","hello"]]"#;
        let old_files = serde_json::from_str::<Vfs>(old).unwrap();
        assert_eq!(serde_json::to_string(&old_files).unwrap(), old);
        assert!(!old_files.requires_assets_feature());
    }
}
