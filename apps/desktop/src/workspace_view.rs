//! Per-user presentation preference, separate from topology and simulation state.
use crate::{Locale, egui, services::label};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const STANDARD: &[u8] = b"netlab-view-v1\nstandard\n";
const ADVANCED: &[u8] = b"netlab-view-v1\nadvanced\n";
const MAX_BYTES: u64 = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Mode {
    #[default]
    Standard,
    Advanced,
}

impl Mode {
    pub(super) fn advanced(self) -> bool {
        self == Self::Advanced
    }

    fn caption(self, locale: Locale) -> &'static str {
        match self {
            Self::Standard => label(locale, "Standard", "Обычный"),
            Self::Advanced => label(locale, "Advanced", "Расширенный"),
        }
    }

    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Standard => STANDARD,
            Self::Advanced => ADVANCED,
        }
    }
}

#[derive(Default)]
pub(super) struct Preference {
    path: Option<PathBuf>,
    mode: Mode,
    save_failed: bool,
}

impl Preference {
    pub(super) fn system() -> Self {
        match crate::preview_profile::PreviewProfile::resolve() {
            crate::preview_profile::PreviewProfile::Isolated(directory) => {
                return Self::open(directory.join("workspace-view-v1"));
            }
            crate::preview_profile::PreviewProfile::Disabled => return Self::default(),
            crate::preview_profile::PreviewProfile::Standard => {}
        }
        // Test desktop constructors remain isolated; the real app opts in at startup.
        #[cfg(debug_assertions)]
        if let Some(directory) = std::env::var_os("NETLAB_DEV_RECOVERY_DIR").map(PathBuf::from)
            && directory.is_absolute()
        {
            return Self::open(directory.join("workspace-view-v1"));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        home.map(|home| {
            Self::open(home.join("Library/Application Support/CardBoard NetLab/workspace-view-v1"))
        })
        .unwrap_or_default()
    }

    fn open(path: PathBuf) -> Self {
        let mode = Self::load(&path).unwrap_or_default();
        Self {
            path: Some(path),
            mode,
            save_failed: false,
        }
    }

    fn load(path: &Path) -> Option<Mode> {
        if !fs::symlink_metadata(path).ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        File::open(path)
            .ok()?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        match bytes.as_slice() {
            STANDARD => Some(Mode::Standard),
            ADVANCED => Some(Mode::Advanced),
            _ => None,
        }
    }

    pub(super) fn mode(&self) -> Mode {
        self.mode
    }

    #[cfg(test)]
    pub(super) fn advanced_for_test(&mut self) {
        self.mode = Mode::Advanced;
    }

    fn set(&mut self, mode: Mode) {
        if self.mode != mode || self.save_failed {
            self.mode = mode;
            self.save_failed = self
                .path
                .as_deref()
                .is_none_or(|path| save(path, mode).is_err());
        }
    }

    pub(super) fn menu(&mut self, ui: &mut egui::Ui, locale: Locale) {
        ui.menu_button(self.mode.caption(locale), |ui| {
            ui.label(label(locale, "Workspace view", "Вид рабочего пространства"));
            for mode in [Mode::Standard, Mode::Advanced] {
                if ui
                    .selectable_label(mode == self.mode, mode.caption(locale))
                    .clicked()
                {
                    self.set(mode);
                    ui.close();
                }
            }
        })
        .response
        .on_hover_text(label(
            locale,
            "Change which diagnostics are shown",
            "Выберите, какие диагностики показывать",
        ));
        if self.save_failed {
            ui.weak(label(
                locale,
                "View active; preference not saved",
                "Вид включён, настройка не сохранена",
            ));
        }
    }
}

fn save(path: &Path, mode: Mode) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let scratch = dir.join(format!(
        ".workspace-view-{}-{timestamp}.tmp",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&scratch)?;
    let written = file.write_all(mode.bytes()).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&scratch, path));
    if result.is_err() {
        let _ = fs::remove_file(scratch);
    }
    result
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::{Desktop, Kind, PingMode};

    #[test]
    fn view_preferences_round_trip_and_reject_noncanonical_files() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("prefs/workspace-view-v1");
        let mut choice = Preference::open(path.clone());
        assert_eq!(choice.mode(), Mode::Standard);
        choice.set(Mode::Advanced);
        assert!(Preference::open(path.clone()).mode().advanced());
        assert!(!choice.save_failed);
        choice.set(Mode::Standard);
        assert_eq!(fs::read(&path).unwrap(), STANDARD);
        fs::write(&path, [ADVANCED, b"junk"].concat()).unwrap();
        assert_eq!(Preference::open(path.clone()).mode(), Mode::Standard);
        fs::write(&path, vec![b'x'; 8000]).unwrap();
        assert_eq!(Preference::open(path).mode(), Mode::Standard);
    }

    #[test]
    fn unavailable_preference_does_not_prevent_switching_and_can_be_retried() {
        let root = tempfile::tempdir().unwrap();
        let occupied = root.path().join("not-a-directory");
        fs::write(&occupied, b"preserve").unwrap();
        let path = occupied.join("view");
        let mut preference = Preference::open(path.clone());
        preference.set(Mode::Advanced);
        assert!(preference.mode().advanced());
        assert!(preference.save_failed);
        assert_eq!(fs::read(&occupied).unwrap(), b"preserve");
        fs::remove_file(occupied).unwrap();
        preference.set(Mode::Advanced);
        assert!(!preference.save_failed);
        assert!(Preference::open(path).mode().advanced());
    }

    #[test]
    fn view_toggles_preserve_draft_history_and_virtual_engine() {
        let root = tempfile::tempdir().unwrap();
        let mut desktop = Desktop::new(&egui::Context::default(), "test".into());
        desktop.workspace_view = Preference::open(root.path().join("view"));
        desktop.workspace.add(Kind::Pc);
        desktop.workspace.add(Kind::Switch);
        assert!(desktop.workspace.schedule());
        let before = desktop.workspace.topology.clone();
        let selected = desktop.workspace.selected;
        let undo = desktop.workspace.undo.len();
        let dirty = desktop.workspace.dirty;
        let state = desktop.workspace.engine.snapshot();
        desktop.ping_mode = PingMode::Example;
        desktop.lab_report = Some(netlab_packet_core::training_echo(false));
        desktop.pdu_event = Some(2);
        desktop.workspace_view.set(Mode::Advanced);
        desktop.workspace_view.set(Mode::Standard);
        assert_eq!(desktop.workspace.topology, before);
        assert_eq!(desktop.workspace.selected, selected);
        assert_eq!(desktop.workspace.undo.len(), undo);
        assert_eq!(desktop.workspace.dirty, dirty);
        assert_eq!(desktop.workspace.engine.snapshot(), state);
        assert!(desktop.lab_report.is_some());
        assert_eq!(desktop.pdu_event, Some(2));
    }
}
