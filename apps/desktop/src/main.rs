use std::{collections::BTreeMap, num::NonZeroUsize};

use eframe::egui::{self, Align2, Color32, Context, FontId, Key, RichText, Sense, Stroke, Vec2};
use netlab_simulation_core::{Applied, Command, DeviceId, Engine, Limits, Snapshot, Step, Tick};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 710.0])
            .with_min_inner_size([760.0, 485.0]),
        ..Default::default()
    };
    eframe::run_native(
        "CardBoard NetLab",
        options,
        Box::new(|cc| {
            let adapter = cc
                .wgpu_render_state
                .as_ref()
                .ok_or_else(|| std::io::Error::other("wgpu render state is unavailable"))?
                .adapter
                .get_info();
            #[cfg(target_os = "macos")]
            if adapter.backend != wgpu::Backend::Metal {
                return Err(std::io::Error::other("Metal backend is required on macOS").into());
            }
            let backend = format!("{:?}", adapter.backend);
            eprintln!("NetLab renderer: {backend} ({})", adapter.name);
            Ok(Box::new(Desktop::new(&cc.egui_ctx, backend)))
        }),
    )
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Locale {
    #[default]
    En,
    Ru,
}

#[derive(Clone, Copy)]
enum Text {
    Workspace,
    Devices,
    AddPc,
    AddSwitch,
    AddRouter,
    Inspector,
    NoSelection,
    Empty,
    Step,
    Schedule,
    Left,
    Right,
    Separate,
    Language,
    Theme,
    Dark,
    Light,
    Offline,
    Tick,
    Pending,
    Delivered,
    NoEvents,
    QueueError,
    Pc,
    Switch,
    Router,
    CanvasHint,
    Device,
    Close,
    Showing,
    Collapse,
}

impl Locale {
    fn get(self, key: Text) -> &'static str {
        use Text::*;
        let (en, ru) = match key {
            Workspace => ("Workspace", "Рабочая область"),
            Devices => ("Device catalog", "Каталог устройств"),
            AddPc => ("Add PC", "Добавить ПК"),
            AddSwitch => ("Add switch", "Добавить коммутатор"),
            AddRouter => ("Add router", "Добавить маршрутизатор"),
            Inspector => ("Inspector", "Инспектор"),
            NoSelection => (
                "Select a device on the canvas.",
                "Выберите устройство на схеме.",
            ),
            Empty => (
                "Start with a device from the catalog",
                "Добавьте устройство из каталога",
            ),
            Step => ("Step", "Шаг"),
            Schedule => ("Queue timer", "Добавить таймер"),
            Left => ("Dock left", "Закрепить слева"),
            Right => ("Dock right", "Закрепить справа"),
            Separate => ("Open device window", "Открыть окно устройства"),
            Language => ("Language", "Язык"),
            Theme => ("Theme", "Тема"),
            Dark => ("Dark", "Тёмная"),
            Light => ("Light", "Светлая"),
            Offline => ("Offline • local workspace", "Автономно • локальная схема"),
            Tick => ("Virtual time", "Виртуальное время"),
            Pending => ("Pending", "В очереди"),
            Delivered => ("Delivered", "Обработано"),
            NoEvents => ("No events to process.", "Нет событий для обработки."),
            QueueError => (
                "Command could not be applied.",
                "Не удалось выполнить команду.",
            ),
            Pc => ("PC", "ПК"),
            Switch => ("Switch", "Коммутатор"),
            Router => ("Router", "Маршрутизатор"),
            CanvasHint => (
                "Click to inspect · double-click to open",
                "Нажмите для выбора · дважды для открытия",
            ),
            Device => ("Device", "Устройство"),
            Close => ("Close", "Закрыть"),
            Showing => ("Show inspector", "Показать инспектор"),
            Collapse => ("Hide inspector", "Скрыть инспектор"),
        };
        match self {
            Self::En => en,
            Self::Ru => ru,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Pc,
    Switch,
    Router,
}

impl Kind {
    fn label(self) -> Text {
        match self {
            Self::Pc => Text::Pc,
            Self::Switch => Text::Switch,
            Self::Router => Text::Router,
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Pc => Color32::from_rgb(63, 206, 178),
            Self::Switch => Color32::from_rgb(240, 171, 87),
            Self::Router => Color32::from_rgb(142, 167, 255),
        }
    }
}

struct Workspace {
    engine: Engine,
    icons: BTreeMap<DeviceId, Kind>,
    selected: Option<DeviceId>,
}

impl Workspace {
    fn new() -> Self {
        Self {
            engine: Engine::new(Limits {
                queue: NonZeroUsize::new(4096).unwrap_or(NonZeroUsize::MIN),
                per_tick: NonZeroUsize::new(512).unwrap_or(NonZeroUsize::MIN),
            }),
            icons: BTreeMap::new(),
            selected: None,
        }
    }
    fn add(&mut self, kind: Kind) -> bool {
        if let Ok(Applied::Device(id)) = self.engine.apply(Command::AddDevice) {
            self.icons.insert(id, kind);
            self.selected = Some(id);
            true
        } else {
            false
        }
    }
    fn schedule(&mut self) -> bool {
        self.selected.is_some_and(|target| {
            self.engine
                .apply(Command::Schedule {
                    target,
                    delay: Tick(1),
                    tag: 1,
                })
                .is_ok()
        })
    }
}

struct Desktop {
    workspace: Workspace,
    locale: Locale,
    backend: String,
    dark: bool,
    inspector_left: bool,
    inspector_visible: bool,
    device_windows: std::collections::BTreeSet<DeviceId>,
    notice: Option<Text>,
}

impl Desktop {
    fn new(ctx: &Context, backend: String) -> Self {
        ctx.set_theme(egui::Theme::Dark);
        Self {
            workspace: Workspace::new(),
            locale: Locale::En,
            backend,
            dark: true,
            inspector_left: false,
            inspector_visible: true,
            device_windows: Default::default(),
            notice: None,
        }
    }

    fn step(&mut self) {
        self.notice = match self.workspace.engine.step() {
            Step::Event(_) => None,
            Step::Idle => Some(Text::NoEvents),
            Step::TickLimit => Some(Text::QueueError),
        };
    }

    fn catalog(&mut self, ctx: &Context) {
        let tr = |key| self.locale.get(key);
        egui::SidePanel::left("catalog")
            .exact_width(169.0)
            .show(ctx, |ui| {
                ui.add_space(12.0);
                ui.heading(tr(Text::Devices));
                ui.add_space(9.0);
                for (kind, label) in [
                    (Kind::Pc, Text::AddPc),
                    (Kind::Switch, Text::AddSwitch),
                    (Kind::Router, Text::AddRouter),
                ] {
                    let button = egui::Button::new(RichText::new(tr(label)).color(if self.dark {
                        kind.color()
                    } else {
                        ui.visuals().text_color()
                    }))
                    .min_size(egui::vec2(ui.available_width(), 31.0));
                    if ui.add(button).clicked() {
                        self.notice = (!self.workspace.add(kind)).then_some(Text::QueueError);
                    }
                    ui.add_space(4.0);
                }
            });
    }

    fn inspector(&mut self, ctx: &Context) {
        if !self.inspector_visible {
            return;
        }
        let tr = |key| self.locale.get(key);
        let panel = if self.inspector_left {
            egui::SidePanel::left("inspector")
        } else {
            egui::SidePanel::right("inspector")
        };
        panel
            .default_width(218.0)
            .width_range(181.0..=340.0)
            .show(ctx, |ui| {
                ui.add_space(12.0);
                ui.heading(tr(Text::Inspector));
                ui.add_space(9.0);
                if let Some(id) = self.workspace.selected {
                    if let Some(&kind) = self.workspace.icons.get(&id) {
                        ui.label(
                            RichText::new(device_name(self.locale, kind, id))
                                .strong()
                                .color(kind.color()),
                        );
                    }
                    ui.add_space(6.0);
                    if ui.button(tr(Text::Separate)).clicked() {
                        self.device_windows.insert(id);
                    }
                } else {
                    ui.label(tr(Text::NoSelection));
                }
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.button(tr(Text::Left)).clicked() {
                        self.inspector_left = true;
                    }
                    if ui.button(tr(Text::Right)).clicked() {
                        self.inspector_left = false;
                    }
                });
            });
    }

    fn canvas(&mut self, ctx: &Context) {
        let tr = |key| self.locale.get(key);
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(tr(Text::Workspace));
            ui.label(tr(Text::CanvasHint));
            ui.add_space(8.0);
            let scene = ui.visuals().extreme_bg_color;
            let grid = ui.visuals().widgets.noninteractive.bg_stroke.color;
            egui::Frame::new()
                .fill(scene)
                .inner_margin(8)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("canvas")
                        .show(ui, |ui| {
                            let width = ui.available_width();
                            let columns = ((width / 138.0) as usize).max(1);
                            let height = ui.available_height().max(110.0).max(
                                self.workspace.icons.len().div_ceil(columns) as f32 * 80.0 + 26.0,
                            );
                            let (response, painter) =
                                ui.allocate_painter(Vec2::new(width, height), Sense::hover());
                            let rect = response.rect;
                            // Work is limited to the visible portion of the scroll area.
                            let clipped = rect.intersect(painter.clip_rect());
                            let start_row = ((clipped.top() - rect.top()) / 22.0).floor() as usize;
                            for row in
                                start_row..=((clipped.bottom() - rect.top()) / 22.0).ceil() as usize
                            {
                                for col in 0..=(width / 22.0) as usize {
                                    painter.circle_filled(
                                        rect.min + egui::vec2(col as f32 * 22.0, row as f32 * 22.0),
                                        0.8,
                                        grid.gamma_multiply(0.55),
                                    );
                                }
                            }
                            if self.workspace.icons.is_empty() {
                                painter.text(
                                    clipped.center(),
                                    Align2::CENTER_CENTER,
                                    tr(Text::Empty),
                                    FontId::proportional(16.0),
                                    ui.visuals().text_color(),
                                );
                            }
                            for (i, (&id, &kind)) in self.workspace.icons.iter().enumerate() {
                                let corner = rect.min
                                    + egui::vec2(
                                        12.0 + (i % columns) as f32 * 136.0,
                                        16.0 + (i / columns) as f32 * 80.0,
                                    );
                                let card = egui::Rect::from_min_size(
                                    corner,
                                    egui::vec2(122.0_f32.min(width - 14.0).max(1.0), 54.0),
                                );
                                if !card.intersects(clipped) {
                                    continue;
                                }
                                let tile = ui.interact(
                                    card,
                                    ui.id().with(("device", id.get())),
                                    Sense::click(),
                                );
                                let label = device_name(self.locale, kind, id);
                                if tile.clicked() {
                                    self.workspace.selected = Some(id);
                                }
                                if tile.double_clicked() {
                                    self.device_windows.insert(id);
                                }
                                let focused = self.workspace.selected == Some(id);
                                painter.rect(
                                    card,
                                    6,
                                    ui.visuals().panel_fill,
                                    Stroke::new(
                                        if focused || tile.hovered() {
                                            2.0_f32
                                        } else {
                                            1.0_f32
                                        },
                                        kind.color(),
                                    ),
                                    egui::StrokeKind::Inside,
                                );
                                painter.circle_filled(
                                    card.left_center() + egui::vec2(10.0, 0.0),
                                    2.5,
                                    kind.color(),
                                );
                                painter.text(
                                    card.center() + egui::vec2(4.0, 0.0),
                                    Align2::CENTER_CENTER,
                                    label,
                                    FontId::proportional(11.0),
                                    ui.visuals().text_color(),
                                );
                            }
                        });
                });
        });
    }
}

fn device_name(locale: Locale, kind: Kind, id: DeviceId) -> String {
    format!("{} {:02}", locale.get(kind.label()), id.get())
}

fn state_text(locale: Locale, state: Snapshot) -> String {
    format!(
        "{}  {}     ·     {}  {}     ·     {}  {}",
        locale.get(Text::Tick),
        state.now.0,
        locale.get(Text::Pending),
        state.pending,
        locale.get(Text::Delivered),
        state.delivered
    )
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::F6)) {
            self.step();
        }
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("NETLAB").strong().size(22.0));
                ui.separator();
                ui.menu_button(self.locale.get(Text::Language), |ui| {
                    if ui
                        .selectable_label(self.locale == Locale::En, "English")
                        .clicked()
                    {
                        self.locale = Locale::En;
                        ui.close();
                    }
                    if ui
                        .selectable_label(self.locale == Locale::Ru, "Русский")
                        .clicked()
                    {
                        self.locale = Locale::Ru;
                        ui.close();
                    }
                });
                ui.menu_button(self.locale.get(Text::Theme), |ui| {
                    for (dark, key) in [(true, Text::Dark), (false, Text::Light)] {
                        if ui
                            .selectable_label(self.dark == dark, self.locale.get(key))
                            .clicked()
                        {
                            self.dark = dark;
                            ctx.set_theme(if dark {
                                egui::Theme::Dark
                            } else {
                                egui::Theme::Light
                            });
                            ui.close();
                        }
                    }
                });
                ui.separator();
                if ui
                    .add_enabled(
                        self.workspace.selected.is_some(),
                        egui::Button::new(self.locale.get(Text::Schedule)),
                    )
                    .clicked()
                {
                    self.notice = (!self.workspace.schedule()).then_some(Text::QueueError);
                }
                if ui
                    .button(format!("{} · F6", self.locale.get(Text::Step)))
                    .clicked()
                {
                    self.step();
                }
                if ui
                    .button(self.locale.get(if self.inspector_visible {
                        Text::Collapse
                    } else {
                        Text::Showing
                    }))
                    .clicked()
                {
                    self.inspector_visible = !self.inspector_visible;
                }
            });
            ui.add_space(6.0);
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(state_text(self.locale, self.workspace.engine.snapshot()));
                ui.separator();
                ui.label(self.locale.get(Text::Offline));
                ui.monospace(&self.backend);
            });
            if let Some(notice) = self.notice {
                ui.label(self.locale.get(notice));
            }
        });
        self.catalog(ctx);
        self.inspector(ctx);
        self.canvas(ctx);
        let locale = self.locale;
        self.device_windows.retain(|&id| {
            let Some(&kind) = self.workspace.icons.get(&id) else {
                return false;
            };
            let name = device_name(locale, kind, id);
            !ctx.show_viewport_immediate(
                egui::ViewportId::from_hash_of(("device", id.get())),
                egui::ViewportBuilder::default()
                    .with_title(&name)
                    .with_inner_size([350.0, 220.0]),
                |dialog, class| {
                    let mut close = dialog.input(|i| i.viewport().close_requested());
                    let mut content = |ui: &mut egui::Ui| {
                        ui.heading(&name);
                        ui.label(format!("{} #{}", locale.get(Text::Device), id.get()));
                        close |= ui.button(locale.get(Text::Close)).clicked();
                    };
                    if class == egui::ViewportClass::Embedded {
                        egui::Window::new(&name).show(dialog, content);
                    } else {
                        egui::CentralPanel::default().show(dialog, &mut content);
                    }
                    close
                },
            )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn metal_backend_is_compiled_in() {
        assert!(wgpu::Instance::enabled_backend_features().contains(wgpu::Backends::METAL));
    }
    #[test]
    fn catalog_actions_reach_the_same_virtual_engine() {
        let mut ws = Workspace::new();
        assert!(!ws.schedule());
        assert!(ws.add(Kind::Pc));
        assert!(ws.schedule());
        assert!(ws.add(Kind::Switch));
        assert!(ws.add(Kind::Router));
        assert!(ws.schedule());
        assert_eq!(ws.engine.snapshot().devices, 3);
        assert!(matches!(ws.engine.step(), Step::Event(timer) if timer.target.get() == 1));
        assert!(matches!(ws.engine.step(), Step::Event(timer) if timer.target.get() == 3));
        assert_eq!(ws.engine.step(), Step::Idle);
    }
    #[test]
    fn switching_locale_changes_view_labels_not_identity() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Switch));
        let id = ws.selected.unwrap();
        assert_eq!(device_name(Locale::En, Kind::Switch, id), "Switch 01");
        assert_eq!(device_name(Locale::Ru, Kind::Switch, id), "Коммутатор 01");
        assert_eq!(ws.selected, Some(id));
    }
}
