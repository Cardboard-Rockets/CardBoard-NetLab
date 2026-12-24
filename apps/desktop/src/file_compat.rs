//! Read-only compatibility preflight. Packet Tracer data never enters the CNL parser.
use crate::{Locale, services::label};
use netlab_project_format::{Error, Opened};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Assessment {
    Native,
    Legacy,
    Pkt,
    Pka,
    Pkz,
    Unknown,
    InvalidNative,
    UnsupportedNative,
    UnreadableNative,
}

impl Assessment {
    fn classify(path: &Path) -> Self {
        match path.extension().and_then(|value| value.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("cnl") => Self::Native,
            Some(ext) if ext.eq_ignore_ascii_case("pkt") => Self::Pkt,
            Some(ext) if ext.eq_ignore_ascii_case("pka") => Self::Pka,
            Some(ext) if ext.eq_ignore_ascii_case("pkz") => Self::Pkz,
            _ => Self::Unknown,
        }
    }

    pub(super) fn describe(self, locale: Locale) -> (&'static str, &'static str) {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Native => (
                tr("NetLab project (.cnl)", "Проект NetLab (.cnl)"),
                tr(
                    "Archive and topology validation passed. This file can be opened in NetLab.",
                    "Архив и топология прошли проверку. Файл можно открыть в NetLab.",
                ),
            ),
            Self::Legacy => (
                tr(
                    "Older NetLab project (.cnl)",
                    "Проект NetLab старой версии (.cnl)",
                ),
                tr(
                    "Opens with migration. Save a separate copy; the original stays unchanged.",
                    "Открывается с переносом данных. Сохраните отдельную копию; оригинал не изменится.",
                ),
            ),
            Self::Pkt => (
                tr(
                    "Packet Tracer project (.pkt)",
                    "Проект Packet Tracer (.pkt)",
                ),
                tr(
                    "Detected by extension. Source version unknown. NetLab import is not available; open the file in Cisco Packet Tracer.",
                    "Тип определён по расширению. Версия неизвестна. Импорт в NetLab недоступен; откройте файл в Cisco Packet Tracer.",
                ),
            ),
            Self::Pka | Self::Pkz => (
                if self == Self::Pka {
                    "Packet Tracer (.pka)"
                } else {
                    "Packet Tracer (.pkz)"
                },
                tr(
                    "Detected by extension. Source version unknown. NetLab cannot open this file.",
                    "Тип определён по расширению. Версия неизвестна. NetLab не открывает такие файлы.",
                ),
            ),
            Self::Unknown => (
                tr("Unknown file type", "Неизвестный тип файла"),
                tr(
                    "NetLab opens its own .cnl project files.",
                    "NetLab открывает собственные файлы проектов .cnl.",
                ),
            ),
            Self::InvalidNative => (
                tr("Invalid NetLab project", "Некорректный проект NetLab"),
                tr(
                    "The archive or topology did not pass validation.",
                    "Архив или топология не прошли проверку.",
                ),
            ),
            Self::UnsupportedNative => (
                tr(
                    "Unsupported NetLab project",
                    "Этот проект NetLab не поддерживается",
                ),
                tr(
                    "The archive declares an unsupported version or required feature. Keep the original unchanged.",
                    "Архив требует неподдерживаемую версию или функцию. Сохраните оригинал без изменений.",
                ),
            ),
            Self::UnreadableNative => (
                tr("Could not read the file", "Не удалось прочитать файл"),
                tr(
                    "Check that the selected .cnl file is still available and readable.",
                    "Проверьте, что выбранный файл .cnl существует и доступен для чтения.",
                ),
            ),
        }
    }
}

pub(super) fn probe(path: &Path) -> Result<Opened, Assessment> {
    let candidate = Assessment::classify(path);
    if candidate != Assessment::Native {
        return Err(candidate);
    }
    netlab_project_format::open(path).map_err(|error| match error {
        Error::Io(_) => Assessment::UnreadableNative,
        Error::Unsupported => Assessment::UnsupportedNative,
        _ => Assessment::InvalidNative,
    })
}

pub(super) fn inspect(path: &Path) -> Assessment {
    match probe(path) {
        Ok(opened) if opened.migrated => Assessment::Legacy,
        Ok(_) => Assessment::Native,
        Err(rejection) => rejection,
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "windows")))]
mod tests {
    use super::*;
    use crate::{Desktop, FileAction, Kind, Workspace, egui};
    use std::fs;

    #[test]
    fn only_native_extension_is_read_and_cnl_is_validated() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lesson.CNL");
        let project = Workspace::new().topology;
        netlab_project_format::save(&path, &project).unwrap();
        assert_eq!(inspect(&path), Assessment::Native);
        assert_eq!(probe(&path).unwrap().project, project);
        let before = fs::read(&path).unwrap();
        let renamed = root.path().join("looks-like.PKT");
        fs::copy(&path, &renamed).unwrap();
        assert_eq!(inspect(&renamed), Assessment::Pkt);
        assert_eq!(fs::read(renamed).unwrap(), before);
        assert_eq!(inspect(&root.path().join("no-file.PKA")), Assessment::Pka);
        assert_eq!(inspect(&root.path().join("no-file.pkz")), Assessment::Pkz);
        assert_eq!(
            inspect(&root.path().join("no-file.cnl")),
            Assessment::UnreadableNative
        );
        assert_eq!(
            inspect(&root.path().join("lesson.zip")),
            Assessment::Unknown
        );
        fs::write(&path, b"not a cnl").unwrap();
        assert_eq!(inspect(&path), Assessment::InvalidNative);
        assert_eq!(fs::read(&path).unwrap(), b"not a cnl");
    }

    #[test]
    fn preflight_preserves_dirty_project_until_valid_candidate_is_accepted() {
        let root = tempfile::tempdir().unwrap();
        let old_path = root.path().join("old.cnl");
        let mut desktop = Desktop::new(&egui::Context::default(), "test".into());
        desktop.path = Some(old_path.clone());
        desktop.workspace.add(Kind::Pc);
        desktop.workspace.schedule();
        let before = desktop.workspace.topology.clone();
        let engine = desktop.workspace.engine.snapshot();
        let good = root.path().join("incoming.cnl");
        let bad = root.path().join("fails.cnl");
        fs::write(&bad, b"incomplete archive").unwrap();
        for rejected in [bad, root.path().join("unknown.pkt")] {
            desktop.queue_open(rejected);
            assert!(desktop.pending_open.is_none());
            assert!(desktop.pending_file.is_none());
            assert!(desktop.file_compatibility.is_some());
            assert_eq!(desktop.workspace.topology, before);
            assert_eq!(desktop.workspace.engine.snapshot(), engine);
            assert_eq!(desktop.path.as_deref(), Some(old_path.as_path()));
            assert!(desktop.workspace.dirty);
        }
        let empty = Workspace::new().topology;
        netlab_project_format::save(&good, &empty).unwrap();
        desktop.queue_open(good.clone());
        assert!(matches!(desktop.pending_file, Some(FileAction::Open)));
        assert_eq!(desktop.workspace.topology, before);
        desktop.cancel_file_action();
        assert!(desktop.pending_open.is_none());
        assert_eq!(desktop.workspace.topology, before);
        desktop.queue_open(good.clone());
        desktop.pending_file = None;
        desktop.apply_file_action(FileAction::Open);
        assert_eq!(desktop.workspace.topology, empty);
        assert_eq!(desktop.path, Some(good));
        assert!(!desktop.workspace.dirty);
    }
}
