//! Shared visual hierarchy for the native workspace and device windows.
use eframe::egui::{self, Color32, Context, CornerRadius, Stroke, Theme, Visuals};

pub(super) fn install(ctx: &Context) {
    for (theme, dark) in [(Theme::Dark, true), (Theme::Light, false)] {
        let mut style = (*ctx.style_of(theme)).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(9.0, 5.0);
        style.spacing.interact_size.y = 27.0;
        style.spacing.window_margin = egui::Margin::same(12);
        style.visuals = palette(dark);
        ctx.set_style_of(theme, style);
    }
}

fn palette(dark: bool) -> Visuals {
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    let rgb = Color32::from_rgb;
    let (panel, window, field, subtle, border, button, hover, active, text, weak, accent) = if dark
    {
        (
            rgb(26, 32, 41),
            rgb(32, 39, 50),
            rgb(16, 22, 30),
            rgb(38, 47, 59),
            rgb(62, 76, 91),
            rgb(42, 53, 66),
            rgb(55, 69, 84),
            rgb(36, 106, 112),
            rgb(232, 239, 247),
            rgb(167, 184, 201),
            rgb(87, 206, 192),
        )
    } else {
        (
            rgb(239, 243, 248),
            rgb(250, 252, 255),
            rgb(255, 255, 255),
            rgb(229, 236, 244),
            rgb(187, 202, 217),
            rgb(223, 232, 241),
            rgb(205, 220, 232),
            rgb(157, 217, 211),
            rgb(28, 42, 58),
            rgb(79, 101, 120),
            rgb(14, 111, 108),
        )
    };
    v.panel_fill = panel;
    v.window_fill = window;
    v.window_stroke = Stroke::new(1.0_f32, border);
    v.extreme_bg_color = field;
    v.code_bg_color = field;
    v.text_edit_bg_color = Some(field);
    v.faint_bg_color = subtle;
    v.hyperlink_color = accent;
    v.weak_text_color = Some(weak);
    v.selection.bg_fill = active;
    v.selection.stroke = Stroke::new(1.5_f32, text);
    v.widgets.noninteractive.fg_stroke.color = text;
    v.widgets.noninteractive.bg_stroke.color = border;
    v.widgets.noninteractive.bg_fill = panel;
    for (widget, fill) in [
        (&mut v.widgets.inactive, button),
        (&mut v.widgets.hovered, hover),
        (&mut v.widgets.active, active),
        (&mut v.widgets.open, active),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0_f32, border);
        widget.fg_stroke.color = text;
        widget.corner_radius = CornerRadius::same(5);
    }
    v.widgets.hovered.bg_stroke.color = accent;
    v.widgets.active.bg_stroke.color = accent;
    v.widgets.open.bg_stroke.color = accent;
    v.window_corner_radius = CornerRadius::same(10);
    v.menu_corner_radius = CornerRadius::same(8);
    v.striped = true;
    v
}

use crate::{Locale, Text, services::label};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Local appearance preferences, separate from project data and runtime.
pub(super) struct Preference {
    path: Option<PathBuf>,
    dark: bool,
    locale: Locale,
    open: bool,
    save_failed: bool,
}

impl Default for Preference {
    fn default() -> Self {
        Self {
            path: None,
            dark: true,
            locale: Locale::En,
            open: false,
            save_failed: false,
        }
    }
}

impl Preference {
    pub(super) fn system() -> Self {
        match crate::preview_profile::PreviewProfile::resolve() {
            crate::preview_profile::PreviewProfile::Isolated(directory) => {
                return Self::from_path(directory.join("appearance-v1"));
            }
            crate::preview_profile::PreviewProfile::Disabled => return Self::default(),
            crate::preview_profile::PreviewProfile::Standard => {}
        }
        #[cfg(debug_assertions)]
        if let Some(directory) = std::env::var_os("NETLAB_DEV_RECOVERY_DIR").map(PathBuf::from)
            && directory.is_absolute()
        {
            return Self::from_path(directory.join("appearance-v1"));
        }
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|home| {
                Self::from_path(
                    home.join("Library/Application Support/CardBoard NetLab/appearance-v1"),
                )
            })
            .unwrap_or_default()
    }

    fn from_path(path: PathBuf) -> Self {
        let (dark, locale) = read_preference(&path).unwrap_or((true, Locale::En));
        Self {
            path: Some(path),
            dark,
            locale,
            ..Self::default()
        }
    }

    pub(super) fn choice(&self) -> (bool, Locale) {
        (self.dark, self.locale)
    }
    pub(super) fn open(&mut self) {
        self.open = true;
    }

    fn apply(&mut self, dark: bool, locale: Locale) {
        self.dark = dark;
        self.locale = locale;
        self.save_failed = self
            .path
            .as_deref()
            .is_some_and(|path| save_preference(path, dark, locale).is_err());
    }

    pub(super) fn show(&mut self, ctx: &Context, dark: &mut bool, locale: &mut Locale) {
        if !self.open {
            return;
        }
        let current = *locale;
        let mut next_dark = *dark;
        let mut next_locale = *locale;
        let mut retry = false;
        egui::Window::new(label(current, "Settings", "Настройки"))
            .id(egui::Id::new("application-settings"))
            .open(&mut self.open)
            .collapsible(false)
            .resizable(false)
            .default_width(285.0)
            .show(ctx, |ui| {
                ui.heading(label(current, "Appearance", "Внешний вид"));
                ui.label(current.get(Text::Theme));
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut next_dark, true, current.get(Text::Dark));
                    ui.selectable_value(&mut next_dark, false, current.get(Text::Light));
                });
                ui.separator();
                ui.label(current.get(Text::Language));
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut next_locale, Locale::En, "English");
                    ui.selectable_value(&mut next_locale, Locale::Ru, "Русский");
                });
                if self.save_failed {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        label(
                            current,
                            "Settings active, but could not be saved.",
                            "Настройки применены, но сохранить их не удалось.",
                        ),
                    );
                    retry = ui
                        .button(label(current, "Retry saving", "Повторить сохранение"))
                        .clicked();
                }
            });
        if next_dark != *dark || next_locale != *locale || retry {
            *dark = next_dark;
            *locale = next_locale;
            ctx.set_theme(if next_dark { Theme::Dark } else { Theme::Light });
            self.apply(next_dark, next_locale);
            ctx.request_repaint();
        }
    }
}

fn preference_bytes(dark: bool, locale: Locale) -> &'static [u8] {
    match (dark, locale) {
        (true, Locale::En) => b"netlab-appearance-v1\ndark\nen\n",
        (true, Locale::Ru) => b"netlab-appearance-v1\ndark\nru\n",
        (false, Locale::En) => b"netlab-appearance-v1\nlight\nen\n",
        (false, Locale::Ru) => b"netlab-appearance-v1\nlight\nru\n",
    }
}

fn read_preference(path: &Path) -> Option<(bool, Locale)> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(64)
        .read_to_end(&mut bytes)
        .ok()?;
    [
        (true, Locale::En),
        (true, Locale::Ru),
        (false, Locale::En),
        (false, Locale::Ru),
    ]
    .into_iter()
    .find(|&(dark, locale)| bytes == preference_bytes(dark, locale))
}

fn save_preference(path: &Path, dark: bool, locale: Locale) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let scratch = parent.join(format!(".appearance-{}-{stamp}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&scratch)?;
    let result = file
        .write_all(preference_bytes(dark, locale))
        .and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&scratch, path));
    if result.is_err() {
        let _ = fs::remove_file(scratch);
    }
    result
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    #[test]
    fn appearance_round_trip_and_malformed_fallback() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("prefs/appearance-v1");
        let mut settings = Preference::from_path(path.clone());
        assert_eq!(settings.choice(), (true, Locale::En));
        for (dark, locale) in [
            (false, Locale::Ru),
            (true, Locale::Ru),
            (false, Locale::En),
            (true, Locale::En),
        ] {
            settings.apply(dark, locale);
            assert!(!settings.save_failed);
            assert_eq!(Preference::from_path(path.clone()).choice(), (dark, locale));
        }
        fs::write(&path, b"netlab-appearance-v1\ndark\nru\nextra").unwrap();
        assert_eq!(Preference::from_path(path).choice(), (true, Locale::En));
    }
    #[test]
    fn settings_remain_active_when_disk_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("file-instead-of-directory");
        fs::write(&parent, b"preserve").unwrap();
        let mut settings = Preference::from_path(parent.join("appearance-v1"));
        settings.apply(false, Locale::Ru);
        assert_eq!(settings.choice(), (false, Locale::Ru));
        assert!(settings.save_failed);
        assert_eq!(fs::read(parent).unwrap(), b"preserve");
    }
}
