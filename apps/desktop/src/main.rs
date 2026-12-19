mod pc;
mod recovery;
mod rip_ui;
mod route_ui;
mod services;
mod vlan;
mod web;

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use eframe::egui::{self, Align2, Color32, Context, FontId, Key, RichText, Sense, Stroke, Vec2};
use netlab_project_format::Project;
use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, Limits, MICROS_PER_TICK, Snapshot, Step, Tick,
};
use netlab_topology::{
    Applied as Edit, Command as Change, Endpoint, LinkId, Medium, NodeId, Position, Profile,
};
use std::path::PathBuf;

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
    VlanTab,
    VlanTable,
    VlanId,
    VlanName,
    VlanSave,
    VlanDelete,
    VlanPort,
    VlanAccess,
    VlanTrunk,
    VlanAccessId,
    VlanNative,
    VlanAllowed,
    VlanAll,
    VlanOnly,
    VlanExcept,
    VlanListHint,
    VlanInactive,
    VlanMismatch,
    VlanCurrent,
    VlanPoweredOff,
    EchoLab,
    SimplePdu,
    PduManual,
    PduExamples,
    PduSource,
    PduDestination,
    PduSelect,
    PduNeedHosts,
    PduSend,
    PduEventList,
    PduPrevious,
    PduNext,
    PduAll,
    PduSnapshot,
    PduStartPaused,
    PduLiveStep,
    PduPlay,
    PduPause,
    PduLiveTime,
    PduActive,
    PduLiveSnapshot,
    PduFilter,
    PduNoEvents,
    PduFailures,
    PduAllKinds,
    PduHeaderBytes,
    EchoProject,
    EchoSelectSource,
    EchoTarget,
    EchoInvalidTarget,
    EchoSize,
    EchoInvalidSize,
    EchoMtu,
    EchoCounters,
    EchoTx,
    EchoRx,
    EchoDrops,
    EchoDuplicate,
    HostAddress,
    HostGateway,
    DeviceTerminal,
    TerminalOffline,
    TerminalInput,
    TerminalRun,
    TerminalHints,
    TerminalNoHints,
    ConfigTab,
    ConfigPaste,
    ConfigPreview,
    ConfigBefore,
    ConfigAfter,
    ConfigCopyRunning,
    ConfigCopyStartup,
    ConfigPasteNote,
    ConfigApplied,
    ConfigCopied,

    DeviceHostname,
    InterfaceAddress,
    ConfigApply,
    ConfigInvalid,
    HostApply,
    HostInvalid,
    EchoReady,
    EchoBlocked,
    EchoIntro,
    EchoUnrun,
    EchoSuccess,
    EchoNoReply,
    EchoError,
    TraceSent,
    TraceReceived,
    TraceLearned,
    TraceArpRetry,
    TraceDhcpRetry,
    TraceTcpRetry,
    OperUp,
    OperDisconnected,
    OperLocalDisabled,
    OperPeerDisabled,
    OperSerialClock,
    DevicePowered,
    OperPowerOff,
    OperPeerPowerOff,
    OperSpeedMismatch,
    OperDuplexMismatch,
    OperWiringMismatch,
    CopperWiring,
    CopperStraight,
    CopperCrossover,
    AutoMdix,
    Ethernet,
    EthernetAuto,
    EthernetSpeed,
    EthernetDuplex,
    EthernetHalf,
    EthernetFull,
    SerialDce,
    SerialDte,
    SerialClockOff,
    SerialTry,
    SerialLast,
    SerialTransferError,
    TraceDropped,
    TraceDone,
    TraceTruncated,

    Workspace,
    Devices,
    AddPc,
    AddServer,
    Server,
    File,
    CloseProject,
    Quit,
    Undo,
    Redo,
    Open,
    Save,
    SaveAs,
    New,
    Discard,
    Keep,
    Unsaved,
    Saved,
    Opened,
    Migrated,
    OriginalProtected,
    Config,
    RunningEnabled,
    StartupEnabled,
    StartupDisabled,
    SaveStartup,
    RestoreStartup,
    FileError,
    RecoverDraft,
    Recovered,
    RecoveryFailed,
    ConnectPort,
    PickPort,
    CancelLink,
    RemoveDevice,
    DuplicateDevice,
    RenameDevice,
    LabelField,
    LabelInvalid,
    CancelEdit,
    Disconnect,
    Cable,
    CableRejected,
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
    ZoomIn,
    ZoomOut,
    ResetZoom,
    Device,
    Close,
    Showing,
    Collapse,
}

impl Locale {
    fn get(self, key: Text) -> &'static str {
        use Text::*;
        let (en, ru) = match key {
            EchoLab => ("Ping lab", "Лаборатория ping"),
            SimplePdu => ("Simple PDU", "Простой PDU"),
            PduManual => ("By address", "По IP-адресу"),
            PduExamples => ("Examples", "Примеры"),
            PduSource => ("Source device", "Устройство-отправитель"),
            PduDestination => ("Destination device", "Устройство-получатель"),
            PduSelect => ("Choose a device", "Выберите устройство"),
            PduNeedHosts => (
                "Add IPv4 addresses to at least two PCs or servers.",
                "Настройте IPv4 хотя бы на двух ПК или серверах.",
            ),
            PduSend => ("Send ICMP Echo", "Отправить ICMP Echo"),
            PduEventList => ("Event list", "Список событий"),
            PduPrevious => ("Previous event", "Предыдущее событие"),
            PduNext => ("Next event", "Следующее событие"),
            PduAll => ("Show all events", "Показать все события"),
            PduStartPaused => ("Start paused", "Подготовить без запуска"),
            PduLiveStep => ("Step simulation", "Шаг симуляции"),
            PduPlay => ("Play", "Воспроизвести"),
            PduPause => ("Pause", "Пауза"),
            PduLiveTime => ("Virtual tick", "Виртуальный такт"),
            PduActive => ("Probe in progress", "Пакет в пути"),
            PduFilter => ("Filter event list", "Фильтр событий"),
            PduNoEvents => ("No matching events.", "Нет подходящих событий."),
            PduFailures => ("Drops", "Сбросы"),
            PduAllKinds => ("All", "Все"),
            PduHeaderBytes => ("Captured header bytes", "Байты заголовка"),
            PduLiveSnapshot => (
                "Runs on a copy of the topology · 1 tick = 100 µs",
                "Запуск на снимке топологии · 1 такт = 100 мкс",
            ),
            PduSnapshot => (
                "Recorded run · 1 tick = 100 µs",
                "Запись запуска · 1 такт = 100 мкс",
            ),
            EchoProject => ("Ping from selected device", "Ping с выбранного устройства"),
            EchoSelectSource => (
                "Select a PC or server with an IPv4 address on the canvas.",
                "Выберите на схеме ПК или сервер с адресом IPv4.",
            ),
            EchoSize => ("ICMP payload size (bytes)", "Данные ICMP (байт)"),
            EchoInvalidSize => (
                "Enter a whole number from 0 to 65535.",
                "Введите целое число от 0 до 65535.",
            ),
            EchoMtu => (
                "Ethernet MTU exceeded on the path.",
                "Превышен MTU одного из портов на пути.",
            ),
            EchoCounters => (
                "Port counters (bytes include FCS)",
                "Счётчики портов (байты включают FCS)",
            ),
            EchoTx => ("TX", "Передано"),
            EchoRx => ("RX", "Получено"),
            EchoDrops => ("Drops", "Сбросы"),
            EchoTarget => ("Destination IPv4", "IPv4 назначения"),
            EchoInvalidTarget => (
                "Enter a valid IPv4 address different from the source.",
                "Введите корректный IPv4-адрес, отличный от адреса отправителя.",
            ),
            EchoDuplicate => (
                "Two devices have the same IPv4 address.",
                "У двух устройств совпадает IPv4-адрес.",
            ),
            DeviceTerminal => ("Device terminal", "Терминал устройства"),
            TerminalOffline => (
                "Virtual commands only. No access to macOS or the Internet.",
                "Только виртуальные команды. Без доступа к macOS и Интернету.",
            ),
            TerminalInput => ("Command", "Команда"),
            TerminalRun => ("Run", "Выполнить"),
            TerminalHints => ("? Help · Tab Complete", "? Подсказка · Tab Дополнить"),
            TerminalNoHints => ("No matching commands", "Нет подходящих команд"),
            ConfigTab => ("Text configuration", "Текстовая конфигурация"),
            ConfigPaste => ("Paste a configuration here", "Вставьте конфигурацию сюда"),
            ConfigPreview => ("Preview replacement", "Предпросмотр замены"),
            ConfigBefore => ("Current running configuration", "Текущая конфигурация"),
            ConfigAfter => (
                "Proposed running configuration",
                "Предлагаемая конфигурация",
            ),
            ConfigCopyRunning => ("Copy running", "Копировать текущую"),
            ConfigCopyStartup => ("Copy startup", "Копировать сохранённую"),
            ConfigPasteNote => (
                "Replaces hostname, interface IPv4 and enabled states. Saved configuration is untouched.",
                "Заменяет имя, IPv4 интерфейсов и состояние портов. Сохранённая конфигурация не меняется.",
            ),
            ConfigApplied => (
                "Running configuration applied",
                "Текущая конфигурация применена",
            ),
            ConfigCopied => ("Configuration copied", "Конфигурация скопирована"),

            DeviceHostname => ("Device hostname", "Имя устройства в терминале"),
            InterfaceAddress => ("Interface IPv4 / prefix", "IPv4 интерфейса / префикс"),
            ConfigApply => ("Apply", "Применить"),
            ConfigInvalid => (
                "Enter a valid value or leave it empty to clear.",
                "Введите допустимое значение или очистите поле.",
            ),
            HostGateway => (
                "Default gateway (optional)",
                "Основной шлюз (необязательно)",
            ),
            HostAddress => (
                "IPv4 / prefix (empty to clear)",
                "IPv4 / префикс (пусто, чтобы удалить)",
            ),
            HostApply => ("Apply IPv4", "Применить IPv4"),
            HostInvalid => (
                "Enter an address and prefix, for example 192.0.2.10/24.",
                "Введите адрес и префикс, например 192.0.2.10/24.",
            ),
            EchoReady => ("Run ping", "Запустить ping"),
            EchoBlocked => (
                "Run with disabled destination port",
                "Запустить с отключённым портом назначения",
            ),
            EchoIntro => (
                "Isolated example: PC → Switch → PC. The open project is not changed.",
                "Изолированный пример: ПК → коммутатор → ПК. Открытый проект не меняется.",
            ),
            EchoUnrun => (
                "Run a ping to see the events.",
                "Запустите ping, чтобы увидеть события.",
            ),
            EchoSuccess => (
                "Echo reply received; virtual ticks",
                "Ответ получен; виртуальные такты",
            ),
            EchoNoReply => ("No echo reply", "Ответ не получен"),
            EchoError => (
                "Could not start the lab",
                "Не удалось запустить лабораторию",
            ),
            TraceSent => ("sent", "отправлено"),
            TraceReceived => ("received", "получено"),
            OperUp => ("Link up", "Линия работает"),
            OperDisconnected => ("Cable disconnected", "Кабель не подключён"),
            OperLocalDisabled => ("Port shut down", "Порт отключён"),
            OperPeerDisabled => ("Peer port shut down", "Порт на другом конце отключён"),
            DevicePowered => ("Power on", "Питание включено"),
            OperPowerOff => ("Device has no power", "Устройство обесточено"),
            OperPeerPowerOff => ("Peer has no power", "На другом конце нет питания"),
            OperSerialClock => (
                "Serial link needs clock",
                "Для Serial нужна тактовая частота",
            ),
            OperWiringMismatch => (
                "Copper pinout does not match",
                "Распайка медного кабеля не подходит",
            ),
            CopperWiring => ("Copper wiring", "Распайка кабеля"),
            CopperStraight => ("Straight-through", "Прямой"),
            CopperCrossover => ("Crossover", "Перекрёстный"),
            AutoMdix => ("Auto-MDI/MDIX", "Авто MDI/MDIX"),
            OperSpeedMismatch => ("Port speeds do not match", "Скорости портов не совпадают"),
            OperDuplexMismatch => (
                "Port duplex settings do not match",
                "Режимы дуплекса не совпадают",
            ),
            Ethernet => ("Ethernet parameters", "Параметры Ethernet"),
            EthernetAuto => ("Auto", "Авто"),
            EthernetSpeed => ("Speed", "Скорость"),
            EthernetDuplex => ("Duplex", "Дуплекс"),
            EthernetHalf => ("Half", "Полудуплекс"),
            EthernetFull => ("Full", "Полный дуплекс"),
            SerialDce => ("DCE clock rate", "Частота DCE"),
            SerialDte => ("DTE follows DCE", "DTE получает частоту от DCE"),
            SerialClockOff => ("Clock off", "Частота не задана"),
            SerialTry => ("Send 64 B on serial link", "Передать 64 Б по Serial"),
            SerialLast => ("Last serial transfer", "Последняя передача Serial"),
            SerialTransferError => ("Serial transfer failed", "Передача по Serial не удалась"),
            TraceArpRetry => ("ARP retry", "Повтор ARP"),
            TraceDhcpRetry => ("DHCP retry", "Повтор DHCP"),
            TraceTcpRetry => ("TCP retry", "Повтор TCP"),
            TraceLearned => ("switch learned MAC", "коммутатор запомнил MAC"),
            TraceDropped => ("dropped", "отброшено"),
            TraceDone => ("completed", "завершено"),
            TraceTruncated => ("Trace limit reached", "Достигнут предел трассы"),

            Workspace => ("Workspace", "Рабочая область"),
            Devices => ("Device catalog", "Каталог устройств"),
            AddServer => ("Add server", "Добавить сервер"),
            Server => ("Server", "Сервер"),
            File => ("File", "Файл"),
            CloseProject => ("Close project", "Закрыть проект"),
            Quit => ("Quit NetLab", "Выйти из NetLab"),
            Undo => ("Undo", "Отменить"),
            Redo => ("Redo", "Повторить"),
            Open => ("Open…", "Открыть…"),
            Save => ("Save", "Сохранить"),
            SaveAs => ("Save as…", "Сохранить как…"),
            New => ("New project", "Новый проект"),
            Discard => ("Discard changes", "Не сохранять изменения"),
            Keep => ("Keep editing", "Продолжить редактирование"),
            Unsaved => ("Unsaved changes", "Несохранённые изменения"),
            Saved => ("Project saved", "Проект сохранён"),
            Opened => ("Project opened", "Проект открыт"),
            Migrated => (
                "Older project opened. Save migration to a new file.",
                "Открыт старый проект. Сохраните миграцию в новый файл.",
            ),
            OriginalProtected => (
                "Choose another file to preserve the original.",
                "Выберите другой файл, чтобы сохранить оригинал.",
            ),
            Config => ("Port configuration", "Настройки портов"),
            RunningEnabled => ("Enabled now", "Сейчас включен"),
            StartupEnabled => ("Saved: enabled", "Сохранён: включен"),
            StartupDisabled => ("Saved: disabled", "Сохранён: выключен"),
            SaveStartup => (
                "Save current port settings",
                "Сохранить текущие настройки портов",
            ),
            RestoreStartup => (
                "Restore saved port settings",
                "Восстановить сохранённые настройки портов",
            ),
            FileError => (
                "Could not read or write this project.",
                "Не удалось открыть или сохранить проект.",
            ),
            RecoverDraft => ("Recover last draft…", "Восстановить последний черновик…"),
            Recovered => (
                "Draft restored. Save to a project file.",
                "Черновик восстановлен. Сохраните его как проект.",
            ),
            RecoveryFailed => (
                "Draft recovery file could not be written.",
                "Не удалось записать черновик для восстановления.",
            ),
            ConnectPort => ("Choose a port to connect", "Выберите порт для соединения"),
            PickPort => (
                "Select another device and its port",
                "Выберите другое устройство и его порт",
            ),
            CancelLink => ("Cancel cable", "Отменить соединение"),
            DuplicateDevice => ("Duplicate device", "Дублировать устройство"),
            RenameDevice => ("Rename device", "Переименовать устройство"),
            LabelField => ("Device name", "Имя устройства"),
            LabelInvalid => (
                "Enter a non-empty name of at most 64 characters without control characters.",
                "Введите имя не длиннее 64 символов, без управляющих символов.",
            ),
            CancelEdit => ("Cancel", "Отмена"),
            RemoveDevice => ("Remove device", "Удалить устройство"),
            Cable => ("Cable", "Кабель"),
            CableRejected => (
                "Select distinct, compatible free ports.",
                "Выберите разные совместимые свободные порты.",
            ),
            Disconnect => ("Disconnect", "Отключить"),
            AddPc => ("Add PC", "Добавить ПК"),
            AddSwitch => ("Add switch", "Добавить коммутатор"),
            AddRouter => ("Add router", "Добавить маршрутизатор"),
            Inspector => ("Inspector", "Инспектор"),
            VlanTab => ("VLAN", "VLAN"),
            VlanTable => ("VLAN directory", "Список VLAN"),
            VlanId => ("VLAN ID", "Номер VLAN"),
            VlanName => ("Name", "Название"),
            VlanSave => ("Add / rename", "Добавить / переименовать"),
            VlanDelete => ("Remove VLAN", "Удалить VLAN"),
            VlanPort => ("Copper port", "Медный порт"),
            VlanAccess => ("Access", "Access"),
            VlanTrunk => ("Trunk", "Trunk"),
            VlanAccessId => ("Access VLAN", "VLAN доступа"),
            VlanNative => ("Native VLAN", "Нативная VLAN"),
            VlanAllowed => ("Allowed VLANs", "Разрешённые VLAN"),
            VlanAll => ("All", "Все"),
            VlanOnly => ("Only listed", "Только указанные"),
            VlanExcept => ("All except listed", "Все, кроме указанных"),
            VlanListHint => ("Example: 2,10-12", "Пример: 2,10-12"),
            VlanInactive => (
                "This VLAN is not configured on this switch.",
                "Эта VLAN не настроена на коммутаторе.",
            ),
            VlanMismatch => (
                "Native VLAN differs on the other end of the trunk.",
                "На другом конце транка настроена другая нативная VLAN.",
            ),
            VlanCurrent => ("Running configuration", "Текущая конфигурация"),
            VlanPoweredOff => ("Switch is powered off.", "Коммутатор выключен."),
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
            ZoomIn => ("Zoom in", "Приблизить"),
            ZoomOut => ("Zoom out", "Отдалить"),
            ResetZoom => ("Reset zoom", "Сбросить масштаб"),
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
    Server,
    Switch,
    Router,
}

impl Kind {
    fn label(self) -> Text {
        match self {
            Self::Pc => Text::Pc,
            Self::Server => Text::Server,
            Self::Switch => Text::Switch,
            Self::Router => Text::Router,
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Server => Color32::from_rgb(206, 153, 241),
            Self::Pc => Color32::from_rgb(63, 206, 178),
            Self::Switch => Color32::from_rgb(240, 171, 87),
            Self::Router => Color32::from_rgb(142, 167, 255),
        }
    }
}

impl From<Profile> for Kind {
    fn from(profile: Profile) -> Self {
        match profile {
            Profile::Computer => Kind::Pc,
            Profile::Server => Kind::Server,
            Profile::Router => Kind::Router,
            Profile::Switch => Kind::Switch,
        }
    }
}
impl Kind {
    fn profile(self) -> Profile {
        match self {
            Self::Pc => Profile::Computer,
            Self::Server => Profile::Server,
            Self::Switch => Profile::Switch,
            Self::Router => Profile::Router,
        }
    }
}
const HISTORY_LIMIT: usize = 24;

fn remember(history: &mut VecDeque<Project>, state: Project) {
    if history.len() >= HISTORY_LIMIT {
        history.pop_front();
    }
    history.push_back(state);
}

struct Workspace {
    engine: Engine,
    topology: Project,
    runtime: BTreeMap<NodeId, DeviceId>,
    selected: Option<NodeId>,
    dirty: bool,
    revision: u64,
    dhcp: Option<(u64, netlab_packet_core::DhcpSession<'static>)>,
    rip: Option<netlab_packet_core::rip::Session>,
    transaction: u32,
    undo: VecDeque<Project>,
    redo: VecDeque<Project>,
}
impl Workspace {
    fn new() -> Self {
        Self {
            engine: Engine::new(Limits {
                queue: NonZeroUsize::new(4096).unwrap_or(NonZeroUsize::MIN),
                per_tick: NonZeroUsize::new(512).unwrap_or(NonZeroUsize::MIN),
            }),
            topology: Project::default(),
            runtime: BTreeMap::new(),
            selected: None,
            dirty: false,
            revision: 0,
            dhcp: None,
            rip: None,
            transaction: 0,
            undo: VecDeque::new(),
            redo: VecDeque::new(),
        }
    }
    fn with_topology(topology: Project) -> Option<Self> {
        let mut ws = Self::new();
        for (id, _) in topology.nodes() {
            let Ok(Applied::Device(runtime)) = ws.engine.apply(Command::AddDevice) else {
                return None;
            };
            ws.runtime.insert(id, runtime);
        }
        ws.topology = topology;
        Some(ws)
    }
    fn add(&mut self, kind: Kind) -> bool {
        let previous = self.topology.clone();
        let i = self.topology.nodes().count() as i32;
        let Ok(Applied::Device(runtime)) = self.engine.apply(Command::AddDevice) else {
            return false;
        };
        let Ok(Edit::NodeAdded(id)) = self.topology.apply(Change::Add {
            profile: kind.profile(),
            name: format!("{} {:02}", kind_token(kind), runtime.get()),
            position: Position {
                x: 16 + (i % 3) * 142,
                y: 16 + (i / 3) * 85,
            },
        }) else {
            let _ = self.engine.apply(Command::RemoveDevice(runtime));
            return false;
        };
        self.runtime.insert(id, runtime);
        self.selected = Some(id);
        self.record(previous);
        true
    }
    fn duplicate(&mut self, source: NodeId) -> bool {
        let Some(node) = self.topology.node(source) else {
            return false;
        };
        let position = Position {
            x: node.position.x.saturating_add(32),
            y: node.position.y.saturating_add(32),
        };
        let previous = self.topology.clone();
        let Ok(Applied::Device(runtime)) = self.engine.apply(Command::AddDevice) else {
            return false;
        };
        let Ok(id) = self.topology.copy_device(
            source,
            format!(
                "{} {:02}",
                kind_token(Kind::from(node.profile)),
                runtime.get()
            ),
            position,
        ) else {
            let _ = self.engine.apply(Command::RemoveDevice(runtime));
            return false;
        };
        self.runtime.insert(id, runtime);
        self.selected = Some(id);
        self.record(previous);
        true
    }

    fn record(&mut self, previous: Project) {
        self.dhcp = None;
        self.record_history(previous);
    }

    fn record_history(&mut self, previous: Project) {
        if self
            .rip
            .as_mut()
            .is_some_and(|session| !session.sync_port_states(&self.topology))
        {
            self.rip = None;
        }
        remember(&mut self.undo, previous);
        self.redo.clear();
        self.dirty = true;
        self.revision = self.revision.wrapping_add(1);
    }
    fn change(&mut self, command: Change) -> bool {
        let previous = self.topology.clone();
        if self.topology.apply(command).is_err() {
            return false;
        }
        self.record_if_changed(previous);
        true
    }
    fn record_if_changed(&mut self, previous: Project) {
        if self.topology != previous {
            self.record(previous);
        }
    }
    fn history(&mut self, redo: bool) -> bool {
        let source = if redo { &mut self.redo } else { &mut self.undo };
        let Some(target) = source.back() else {
            return false;
        };
        let mut engine = self.engine.clone();
        let mut runtime = self.runtime.clone();
        for (&node, &device) in &self.runtime {
            if target.node(node).is_none() {
                if engine.apply(Command::RemoveDevice(device)).is_err() {
                    return false;
                }
                runtime.remove(&node);
            }
        }
        for (node, _) in target.nodes() {
            if let std::collections::btree_map::Entry::Vacant(slot) = runtime.entry(node) {
                let Ok(Applied::Device(id)) = engine.apply(Command::AddDevice) else {
                    return false;
                };
                slot.insert(id);
            }
        }
        let Some(target) = source.pop_back() else {
            return false;
        };
        let target = target.historical(&self.topology);
        let previous = std::mem::replace(&mut self.topology, target);
        remember(if redo { &mut self.undo } else { &mut self.redo }, previous);
        self.engine = engine;
        self.runtime = runtime;
        self.dhcp = None;
        if self
            .rip
            .as_mut()
            .is_some_and(|session| !session.sync_port_states(&self.topology))
        {
            self.rip = None;
        }
        self.selected = self
            .selected
            .filter(|&node| self.topology.node(node).is_some());
        self.dirty = true;
        self.revision = self.revision.wrapping_add(1);
        true
    }
    fn remove(&mut self, id: NodeId) {
        if self.change(Change::Remove(id)) {
            if let Some(runtime) = self.runtime.remove(&id) {
                let _ = self.engine.apply(Command::RemoveDevice(runtime));
            }
            self.selected = None;
        }
    }
    fn schedule(&mut self) -> bool {
        self.selected
            .and_then(|id| self.runtime.get(&id))
            .is_some_and(|&target| {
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
fn kind_token(kind: Kind) -> &'static str {
    match kind {
        Kind::Pc => "PC",
        Kind::Server => "Server",
        Kind::Router => "Router",
        Kind::Switch => "Switch",
    }
}

#[derive(Clone, Copy)]
enum FileAction {
    Recover,
    Open,
    New,
    Quit,
}

#[derive(Clone, Copy)]
struct DeviceDrag {
    node: NodeId,
    origin: Position,
    pointer: egui::Pos2,
    preview: Option<Position>,
    scale: f32,
}

impl DeviceDrag {
    fn position(self, cursor: egui::Pos2) -> Position {
        let delta = (cursor - self.pointer) / self.scale;
        let axis = |origin: i32, pixels: f32| {
            origin
                .saturating_add(pixels.round() as i32)
                .clamp(0, 500_000)
        };
        Position {
            x: axis(self.origin.x, delta.x),
            y: axis(self.origin.y, delta.y),
        }
    }
}

type SerialResult = (
    Endpoint,
    Result<netlab_packet_core::serial::Transfer, netlab_packet_core::serial::Error>,
);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PingMode {
    #[default]
    Simple,
    Address,
    Example,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum EventFilter {
    #[default]
    All,
    Arp,
    Icmp,
    Drops,
}

impl EventFilter {
    fn accepts(self, action: netlab_packet_core::Action) -> bool {
        use netlab_packet_core::{Action, Protocol};
        match self {
            Self::All => true,
            Self::Arp => matches!(
                action,
                Action::ArpRetry { .. }
                    | Action::Sent {
                        protocol: Protocol::ArpRequest | Protocol::ArpReply,
                        ..
                    }
                    | Action::Received {
                        protocol: Protocol::ArpRequest | Protocol::ArpReply,
                        ..
                    }
            ),
            Self::Icmp => matches!(
                action,
                Action::Complete { .. }
                    | Action::Sent {
                        protocol: Protocol::EchoRequest
                            | Protocol::EchoReply
                            | Protocol::TimeExceeded,
                        ..
                    }
                    | Action::Received {
                        protocol: Protocol::EchoRequest
                            | Protocol::EchoReply
                            | Protocol::TimeExceeded,
                        ..
                    }
            ),
            Self::Drops => matches!(action, Action::Dropped { .. }),
        }
    }
}

#[derive(Default)]
struct DeviceTerminal {
    session: netlab_device_cli::Session,
    input: String,
    transcript: VecDeque<String>,
    config_open: bool,
    config_text: String,
    config_plan: Option<netlab_device_cli::ConfigPlan>,
    config_notice: Option<Text>,
    config_error: Option<netlab_device_cli::ConfigError>,
}

impl DeviceTerminal {
    fn append(&mut self, line: String) {
        const HISTORY: usize = 96;
        const LINE: usize = 2048;
        if self.transcript.len() == HISTORY {
            self.transcript.pop_front();
        }
        self.transcript.push_back(line.chars().take(LINE).collect());
    }

    fn prompt_ui(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        ui.weak(locale.get(Text::TerminalOffline));
        ui.weak(locale.get(Text::TerminalHints));
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt(("terminal-log", id.get()))
            .stick_to_bottom(true)
            .max_height((ui.available_height() - 70.0).max(85.0))
            .show(ui, |ui| {
                for line in &self.transcript {
                    ui.monospace(line);
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            let prompt = self
                .session
                .prompt(&workspace.topology, id)
                .unwrap_or_default();
            ui.monospace(prompt);
            let field_id = ui.make_persistent_id(("terminal-input", id.get()));
            let mut tab_handled = false;
            if ui.memory(|mem| mem.has_focus(field_id))
                && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::Tab))
            {
                tab_handled = true;
                if let Some(line) = self.session.complete(&workspace.topology, id, &self.input) {
                    self.input = line;
                } else {
                    self.suggest(workspace, id, locale);
                }
            }
            let mut field = egui::TextEdit::singleline(&mut self.input)
                .id(field_id)
                .font(egui::TextStyle::Monospace)
                .hint_text(locale.get(Text::TerminalInput))
                .desired_width(220.0)
                .char_limit(513)
                .show(ui);
            let hint = field.response.changed() && self.input.ends_with('?');
            if hint {
                self.input.pop();
                self.suggest(workspace, id, locale);
            }
            if tab_handled || hint {
                field.response.request_focus();
                let end = egui::text::CCursor::new(self.input.chars().count());
                field
                    .state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(end)));
                field.state.store(ui.ctx(), field_id);
            }
            let enter =
                field.response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
            if ui.button(locale.get(Text::TerminalRun)).clicked() || (enter && !hint) {
                self.execute(workspace, id, locale);
                field.response.request_focus();
            }
        });
    }

    fn configuration_ui(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        egui::ScrollArea::vertical()
            .id_salt(("text-config", id.get()))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (startup, label) in [
                        (false, Text::ConfigCopyRunning),
                        (true, Text::ConfigCopyStartup),
                    ] {
                        if ui.button(locale.get(label)).clicked() {
                            self.config_notice = None;
                            self.config_error = None;
                            match netlab_device_cli::export_config(&workspace.topology, id, startup)
                            {
                                Ok(config) => {
                                    ui.ctx().copy_text(config);
                                    self.config_notice = Some(Text::ConfigCopied);
                                }
                                Err(error) => self.config_error = Some(error),
                            }
                        }
                    }
                });
                ui.weak(locale.get(Text::ConfigPasteNote));
                if ui
                    .add(
                        egui::TextEdit::multiline(&mut self.config_text)
                            .font(egui::TextStyle::Monospace)
                            .hint_text(locale.get(Text::ConfigPaste))
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .char_limit(32 * 1024 + 1),
                    )
                    .changed()
                {
                    self.config_plan = None;
                    self.config_error = None;
                    self.config_notice = None;
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button(locale.get(Text::ConfigPreview)).clicked() {
                        self.config_plan = None;
                        self.config_error = None;
                        self.config_notice = None;
                        match netlab_device_cli::preflight_config(
                            &workspace.topology,
                            id,
                            &self.config_text,
                        ) {
                            Ok(plan) => self.config_plan = Some(plan),
                            Err(error) => self.config_error = Some(error),
                        }
                    }
                    if ui
                        .add_enabled(
                            self.config_plan.is_some(),
                            egui::Button::new(locale.get(Text::ConfigApply)),
                        )
                        .clicked()
                        && let Some(plan) = self.config_plan.take()
                    {
                        let before = workspace.topology.clone();
                        match plan.apply(&mut workspace.topology) {
                            Ok(()) => {
                                workspace.record_if_changed(before);
                                self.config_notice = Some(Text::ConfigApplied);
                            }
                            Err(error) => self.config_error = Some(error),
                        }
                    }
                });
                if let Some(notice) = self.config_notice {
                    ui.label(locale.get(notice));
                }
                if let Some(error) = self.config_error {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        config_diagnostic(error, locale),
                    );
                }
                if let Some(plan) = &self.config_plan {
                    for (label, text) in [
                        (Text::ConfigBefore, plan.before()),
                        (Text::ConfigAfter, plan.after()),
                    ] {
                        ui.separator();
                        ui.label(locale.get(label));
                        ui.monospace(text);
                    }
                }
            });
    }

    fn suggest(&mut self, workspace: &Workspace, id: NodeId, locale: Locale) {
        let choices = self
            .session
            .suggestions(&workspace.topology, id, &self.input);
        if choices.is_empty() {
            self.append(locale.get(Text::TerminalNoHints).into());
        } else {
            for choice in choices {
                self.append(choice);
            }
        }
    }

    fn execute(&mut self, workspace: &mut Workspace, id: NodeId, locale: Locale) {
        if self.input.trim().is_empty() {
            self.input.clear();
            return;
        }
        let line = std::mem::take(&mut self.input);
        let prompt = self
            .session
            .prompt(&workspace.topology, id)
            .unwrap_or_default();
        self.append(format!("{prompt} {line}"));
        let previous = workspace.topology.clone();
        let bindings: Vec<_> = workspace
            .dhcp
            .as_ref()
            .filter(|(revision, runtime)| {
                *revision == workspace.revision && runtime.service_endpoint().node == id
            })
            .into_iter()
            .flat_map(|(_, runtime)| runtime.bindings())
            .map(|(client, lease)| netlab_device_cli::DhcpBinding {
                address: lease.address,
                client_mac: client.0,
                expires_at_tick: lease.expires.0,
            })
            .collect();
        let rip_rows: Option<Vec<_>> = workspace.rip.as_ref().map(|runtime| {
            runtime
                .routes(id)
                .map(|(destination, route)| netlab_device_cli::RipRoute {
                    destination,
                    next_hop: route.next_hop,
                    port: route.learned_from.via.port,
                    metric: route.metric,
                })
                .collect()
        });
        match self.session.execute_with_runtime(
            &mut workspace.topology,
            id,
            &line,
            Some(&bindings),
            rip_rows.as_deref(),
        ) {
            Ok(reply) => {
                workspace.record_if_changed(previous);
                for line in reply.output.lines() {
                    self.append(line.into());
                }
            }
            Err(error) => {
                let message = match locale {
                    Locale::Ru => format!("Ошибка {:?}, столбец {}", error.kind, error.column),
                    _ => format!("Error {:?}, column {}", error.kind, error.column),
                };
                self.append(message);
            }
        }
    }
}

fn config_diagnostic(error: netlab_device_cli::ConfigError, locale: Locale) -> String {
    use netlab_device_cli::ConfigError;
    let (en, ru) = match error {
        ConfigError::TooLarge => (
            "Configuration exceeds 48 KiB",
            "Размер конфигурации больше 48 КиБ",
        ),
        ConfigError::TooManyLines => (
            "Configuration exceeds 768 lines",
            "В конфигурации больше 768 строк",
        ),
        ConfigError::Empty => ("No configuration commands found", "Нет команд конфигурации"),
        ConfigError::StalePreview => (
            "Target changed. Make a new preview.",
            "Настройки изменились. Обновите предпросмотр.",
        ),
        ConfigError::Device(kind) => {
            return match locale {
                Locale::Ru => format!("Ошибка устройства: {kind:?}"),
                _ => format!("Device error: {kind:?}"),
            };
        }
        ConfigError::Line { number, error } => {
            return match locale {
                Locale::Ru => format!(
                    "Строка {number}, столбец {}: {:?}",
                    error.column, error.kind
                ),
                _ => format!("Line {number}, column {}: {:?}", error.column, error.kind),
            };
        }
        ConfigError::NonConfigurationCommand { number, column } => {
            return match locale {
                Locale::Ru => format!(
                    "Строка {number}, столбец {column}: здесь разрешены только команды конфигурации"
                ),
                _ => format!(
                    "Line {number}, column {column}: only configuration commands are allowed here"
                ),
            };
        }
    };
    (if matches!(locale, Locale::Ru) { ru } else { en }).into()
}

#[derive(Default)]
struct ConfigDraft {
    model: String,
    input: String,
    invalid: bool,
}

impl ConfigDraft {
    fn update(&mut self, current: String) {
        if self.model != current {
            self.input.clone_from(&current);
            self.model = current;
            self.invalid = false;
        }
    }

    fn show(&mut self, ui: &mut egui::Ui, locale: Locale, label: Text, limit: usize) -> bool {
        ui.label(locale.get(label));
        let applied = ui
            .horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.input)
                    .desired_width(125.0)
                    .char_limit(limit);
                if ui.add(edit).changed() {
                    self.invalid = false;
                }
                ui.button(locale.get(Text::ConfigApply)).clicked()
            })
            .inner;
        if self.invalid {
            ui.colored_label(ui.visuals().error_fg_color, locale.get(Text::ConfigInvalid));
        }
        applied
    }
}

struct Desktop {
    workspace: Workspace,
    locale: Locale,
    backend: String,
    dark: bool,
    inspector_left: bool,
    inspector_visible: bool,
    device_windows: std::collections::BTreeSet<NodeId>,
    focus_device_window: Option<NodeId>,
    terminals: BTreeMap<NodeId, DeviceTerminal>,
    vlan_drafts: BTreeMap<NodeId, vlan::Draft>,
    computers: BTreeMap<NodeId, pc::ComputerDesktop>,
    servers: BTreeMap<NodeId, services::ServerDesktop>,
    hostname_drafts: BTreeMap<NodeId, ConfigDraft>,
    interface_drafts: BTreeMap<Endpoint, ConfigDraft>,
    pending_port: Option<Endpoint>,
    selected_cable: Option<LinkId>,
    rename: Option<(NodeId, String)>,
    lab_open: bool,
    ping_mode: PingMode,
    pdu_source: Option<NodeId>,
    pdu_target: Option<NodeId>,
    pdu_event: Option<usize>,
    pdu_filter: EventFilter,
    pdu_session: Option<netlab_packet_core::EchoSession>,
    pdu_playback: Option<(Instant, Tick)>,
    serial_result: Option<SerialResult>,
    ipv4_edit: Option<(NodeId, ConfigDraft, ConfigDraft)>,
    route_draft: route_ui::Draft,
    rip_draft: rip_ui::Draft,
    echo_destination: String,
    echo_invalid_destination: bool,
    echo_size: String,
    echo_invalid_size: bool,
    lab_report: Option<Result<netlab_packet_core::EchoReport, netlab_packet_core::Error>>,
    path: Option<PathBuf>,
    migrated_source: Option<PathBuf>,
    pending_file: Option<FileAction>,
    drag: Option<DeviceDrag>,
    zoom: f32,
    allow_close: bool,
    recovery: recovery::Recovery,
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
            vlan_drafts: Default::default(),
            focus_device_window: None,
            terminals: Default::default(),
            computers: Default::default(),
            servers: Default::default(),
            hostname_drafts: Default::default(),
            interface_drafts: Default::default(),
            pending_port: None,
            selected_cable: None,
            rename: None,
            lab_open: false,
            ping_mode: PingMode::default(),
            pdu_source: None,
            pdu_target: None,
            pdu_event: None,
            pdu_filter: EventFilter::default(),
            pdu_session: None,
            pdu_playback: None,
            serial_result: None,
            ipv4_edit: None,
            route_draft: Default::default(),
            rip_draft: Default::default(),
            echo_destination: String::new(),
            echo_invalid_destination: false,
            echo_size: "32".into(),
            echo_invalid_size: false,
            lab_report: None,
            path: None,
            migrated_source: None,
            pending_file: None,
            drag: None,
            zoom: 1.0,
            allow_close: false,
            recovery: recovery::Recovery::new(),
            notice: None,
        }
    }

    fn history(&mut self, redo: bool) {
        if self.pending_file.is_none() && self.workspace.history(redo) {
            self.drag = None;
            self.pending_port = None;
            self.selected_cable = None;
            self.rename = None;
            self.ipv4_edit = None;
            self.serial_result = None;
            self.notice = None;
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
                    (Kind::Server, Text::AddServer),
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
                        self.selected_cable = None;
                        self.notice = (!self.workspace.add(kind)).then_some(Text::QueueError);
                    }
                    ui.add_space(4.0);
                }
            });
    }

    fn ping_lab(&mut self, ctx: &Context) {
        if !self.lab_open {
            self.pdu_playback = None;
            return;
        }
        let tr = |key| self.locale.get(key);
        egui::Window::new(tr(Text::EchoLab))
            .id(egui::Id::new("isolated-ping-lab"))
            .open(&mut self.lab_open)
            .collapsible(false)
            .default_width(510.0)
            .show(ctx, |ui| {
                let previous_mode = self.ping_mode;
                ui.horizontal_wrapped(|ui| {
                    for (mode, key) in [
                        (PingMode::Simple, Text::SimplePdu),
                        (PingMode::Address, Text::PduManual),
                        (PingMode::Example, Text::PduExamples),
                    ] {
                        ui.selectable_value(&mut self.ping_mode, mode, tr(key));
                    }
                });
                if previous_mode != self.ping_mode {
                    self.lab_report = None;
                    self.pdu_event = None;
                    self.pdu_session = None;
                    self.pdu_playback = None;
                }
                ui.separator();
                match self.ping_mode {
                    PingMode::Simple => {
                        let topology = &self.workspace.topology;
                        let devices: Vec<_> = topology
                            .nodes()
                            .filter_map(|(id, node)| {
                                let ip = topology.host_ipv4(id, false)?.address();
                                Some((id, node.name.as_str(), ip))
                            })
                            .collect();
                        if devices.len() < 2 {
                            ui.label(tr(Text::PduNeedHosts));
                        }
                        let previous_pair = (self.pdu_source, self.pdu_target);
                        if !devices.iter().any(|&(id, ..)| Some(id) == self.pdu_source) {
                            self.pdu_source = self
                                .workspace
                                .selected
                                .filter(|selected| devices.iter().any(|&(id, ..)| id == *selected));
                        }
                        pick_pdu_device(
                            ui,
                            tr(Text::PduSource),
                            tr(Text::PduSelect),
                            &devices,
                            &mut self.pdu_source,
                            None,
                        );
                        if self.pdu_target == self.pdu_source
                            || !devices.iter().any(|&(id, ..)| Some(id) == self.pdu_target)
                        {
                            self.pdu_target = None;
                        }
                        pick_pdu_device(
                            ui,
                            tr(Text::PduDestination),
                            tr(Text::PduSelect),
                            &devices,
                            &mut self.pdu_target,
                            self.pdu_source,
                        );
                        if previous_pair != (self.pdu_source, self.pdu_target) {
                            self.lab_report = None;
                            self.pdu_event = None;
                            self.pdu_session = None;
                            self.pdu_playback = None;
                        }
                        let pair =
                            self.pdu_source
                                .zip(self.pdu_target)
                                .and_then(|(source, target)| {
                                    Some((source, topology.host_ipv4(target, false)?.address()))
                                });
                        ui.horizontal_wrapped(|ui| {
                            let send = ui
                                .add_enabled(pair.is_some(), egui::Button::new(tr(Text::PduSend)));
                            let paused = ui.add_enabled(
                                pair.is_some(),
                                egui::Button::new(tr(Text::PduStartPaused)),
                            );
                            if let Some((source, ip)) = pair {
                                if send.clicked() {
                                    self.pdu_event = None;
                                    self.pdu_session = None;
                                    self.pdu_playback = None;
                                    self.lab_report = Some(netlab_packet_core::project_echo(
                                        topology, source, ip,
                                    ));
                                } else if paused.clicked() {
                                    self.pdu_event = None;
                                    self.pdu_playback = None;
                                    match netlab_packet_core::start_project_echo(
                                        topology, source, ip,
                                    ) {
                                        Ok(session) => {
                                            self.lab_report = None;
                                            self.pdu_session = Some(session);
                                        }
                                        Err(error) => {
                                            self.pdu_session = None;
                                            self.lab_report = Some(Err(error));
                                        }
                                    }
                                }
                            }
                        });
                        if let Some(session) = self.pdu_session.as_mut() {
                            ui.horizontal_wrapped(|ui| {
                                let playing = self.pdu_playback.is_some();
                                if ui
                                    .add_enabled(
                                        !session.is_complete() && !playing,
                                        egui::Button::new(tr(Text::PduLiveStep)),
                                    )
                                    .clicked()
                                {
                                    self.pdu_event = None;
                                    session.step();
                                }
                                let play_pause = if playing {
                                    Text::PduPause
                                } else {
                                    Text::PduPlay
                                };
                                if ui
                                    .add_enabled(
                                        !session.is_complete(),
                                        egui::Button::new(tr(play_pause)),
                                    )
                                    .clicked()
                                {
                                    self.pdu_event = None;
                                    self.pdu_playback =
                                        (!playing).then(|| (Instant::now(), session.now()));
                                }
                                if let Some((start, base)) = self.pdu_playback {
                                    let elapsed = u64::try_from(start.elapsed().as_micros())
                                        .unwrap_or(u64::MAX);
                                    session.advance_until(
                                        Tick(base.0.saturating_add(elapsed / MICROS_PER_TICK)),
                                        64,
                                    );
                                    if session.is_complete() {
                                        self.pdu_playback = None;
                                    } else {
                                        ctx.request_repaint_after(Duration::from_millis(16));
                                    }
                                }
                                ui.label(format!("{}: {}", tr(Text::PduLiveTime), session.now().0));
                            });
                        }
                    }
                    PingMode::Address => {
                        if let Some((source, ip)) = self.workspace.selected.and_then(|id| {
                            self.workspace
                                .topology
                                .host_ipv4(id, false)
                                .map(|ip| (id, ip))
                        }) {
                            if let Some(node) = self.workspace.topology.node(source) {
                                ui.label(format!("{} · {}", node.name, ip.address()));
                            }
                            ui.label(tr(Text::EchoTarget));
                            if ui
                                .text_edit_singleline(&mut self.echo_destination)
                                .changed()
                            {
                                self.echo_invalid_destination = false;
                            }
                            ui.label(tr(Text::EchoSize));
                            if ui.text_edit_singleline(&mut self.echo_size).changed() {
                                self.echo_invalid_size = false;
                            }
                            if ui.button(tr(Text::EchoProject)).clicked() {
                                let target = self.echo_destination.trim().parse();
                                let size = self.echo_size.trim().parse::<u16>();
                                self.echo_invalid_destination = target.is_err();
                                self.echo_invalid_size = size.is_err();
                                self.pdu_event = None;
                                self.lab_report = match (target, size) {
                                    (Ok(target), Ok(size)) => {
                                        Some(netlab_packet_core::project_echo_with_size(
                                            &self.workspace.topology,
                                            source,
                                            target,
                                            usize::from(size),
                                        ))
                                    }
                                    _ => None,
                                };
                            }
                            if self.echo_invalid_destination {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    tr(Text::EchoInvalidTarget),
                                );
                            }
                            if self.echo_invalid_size {
                                ui.colored_label(
                                    ui.visuals().error_fg_color,
                                    tr(Text::EchoInvalidSize),
                                );
                            }
                        } else {
                            ui.label(tr(Text::EchoSelectSource));
                        }
                    }
                    PingMode::Example => {
                        ui.label(tr(Text::EchoIntro));
                        if ui.button(tr(Text::EchoReady)).clicked() {
                            self.echo_invalid_destination = false;
                            self.echo_invalid_size = false;
                            self.pdu_event = None;
                            self.lab_report = Some(netlab_packet_core::training_echo(false));
                        }
                        if ui.button(tr(Text::EchoBlocked)).clicked() {
                            self.echo_invalid_destination = false;
                            self.echo_invalid_size = false;
                            self.pdu_event = None;
                            self.lab_report = Some(netlab_packet_core::training_echo(true));
                        }
                    }
                }
                ui.separator();
                let live_complete = self
                    .pdu_session
                    .as_ref()
                    .is_none_or(|session| session.is_complete());
                let report = self
                    .pdu_session
                    .as_ref()
                    .map(|session| Ok(session.view()))
                    .or_else(|| {
                        self.lab_report
                            .as_ref()
                            .map(|r| r.as_ref().map(|r| r.view()).map_err(|error| *error))
                    });
                match report {
                    None => {
                        ui.label(tr(Text::EchoUnrun));
                    }
                    Some(Err(error)) => {
                        use netlab_packet_core::Error;
                        let message = match error {
                            Error::InvalidDestination => Text::EchoInvalidTarget,
                            Error::DuplicateHost => Text::EchoDuplicate,
                            _ => Text::EchoError,
                        };
                        ui.colored_label(ui.visuals().error_fg_color, tr(message));
                    }
                    Some(Ok(report)) => {
                        if let Some(rtt) = report.rtt {
                            ui.label(format!("{}: {}", tr(Text::EchoSuccess), rtt.0));
                        } else if !live_complete {
                            ui.label(tr(Text::PduActive));
                        } else {
                            ui.label(tr(Text::EchoNoReply));
                        }
                        if report.trace.iter().any(|entry| {
                            matches!(
                                entry.action,
                                netlab_packet_core::Action::Dropped {
                                    reason: netlab_packet_core::Drop::MtuExceeded,
                                    ..
                                }
                            )
                        }) {
                            ui.colored_label(ui.visuals().error_fg_color, tr(Text::EchoMtu));
                        }
                        if report.trace_truncated {
                            ui.label(tr(Text::TraceTruncated));
                        }
                        if !report.ports.is_empty() {
                            ui.collapsing(tr(Text::EchoCounters), |ui| {
                                egui::ScrollArea::vertical()
                                    .id_salt("ping-ports")
                                    .max_height(145.0)
                                    .show(ui, |ui| {
                                        for (port, c) in report.ports {
                                            ui.monospace(format!(
                                                "{}:{}  {} {} / {} B  {} {} / {} B  {} {}",
                                                port.node.get(),
                                                port.port + 1,
                                                tr(Text::EchoTx),
                                                c.frames_sent,
                                                c.bytes_sent,
                                                tr(Text::EchoRx),
                                                c.frames_received,
                                                c.bytes_received,
                                                tr(Text::EchoDrops),
                                                c.frame_drops,
                                            ));
                                        }
                                    });
                            });
                        }
                        ui.heading(tr(Text::PduEventList));
                        ui.small(tr(if self.pdu_session.is_some() {
                            Text::PduLiveSnapshot
                        } else {
                            Text::PduSnapshot
                        }));
                        let previous_filter = self.pdu_filter;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(tr(Text::PduFilter));
                            for (filter, label) in [
                                (EventFilter::All, tr(Text::PduAllKinds)),
                                (EventFilter::Arp, "ARP"),
                                (EventFilter::Icmp, "ICMP"),
                                (EventFilter::Drops, tr(Text::PduFailures)),
                            ] {
                                ui.selectable_value(&mut self.pdu_filter, filter, label);
                            }
                        });
                        if previous_filter != self.pdu_filter {
                            self.pdu_event = None;
                        }
                        let events: Vec<_> = report
                            .trace
                            .iter()
                            .filter(|entry| self.pdu_filter.accepts(entry.action))
                            .collect();
                        let total = events.len();
                        if total == 0 {
                            ui.label(tr(Text::PduNoEvents));
                        }
                        ui.horizontal_wrapped(|ui| {
                            let prev = self.pdu_event.and_then(|index| index.checked_sub(1));
                            let next = match self.pdu_event {
                                None => (total > 0).then_some(0),
                                Some(index) => (index + 1 < total).then_some(index + 1),
                            };
                            if ui
                                .add_enabled(
                                    prev.is_some(),
                                    egui::Button::new(tr(Text::PduPrevious)),
                                )
                                .clicked()
                            {
                                self.pdu_event = prev;
                            }
                            if ui
                                .add_enabled(next.is_some(), egui::Button::new(tr(Text::PduNext)))
                                .clicked()
                            {
                                self.pdu_event = next;
                            }
                            if ui
                                .add_enabled(
                                    self.pdu_event.is_some(),
                                    egui::Button::new(tr(Text::PduAll)),
                                )
                                .clicked()
                            {
                                self.pdu_event = None;
                            }
                            if let Some(index) = self.pdu_event {
                                ui.monospace(format!("{}/{}", index + 1, total));
                            }
                        });
                        if let Some(entry) = self.pdu_event.and_then(|index| events.get(index)) {
                            ui.monospace(lab_trace(self.locale, entry));
                            packet_headers(ui, self.locale, entry.action);
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("pdu-events")
                                .max_height(280.0)
                                .show_rows(
                                    ui,
                                    ui.text_style_height(&egui::TextStyle::Monospace),
                                    total,
                                    |ui, rows| {
                                        for index in rows {
                                            let entry = events[index];
                                            if ui
                                                .selectable_label(
                                                    false,
                                                    RichText::new(lab_trace(self.locale, entry))
                                                        .monospace(),
                                                )
                                                .clicked()
                                            {
                                                self.pdu_event = Some(index);
                                            }
                                        }
                                    },
                                );
                        }
                    }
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
                let cable = self.selected_cable.and_then(|selected| {
                    self.workspace
                        .topology
                        .links()
                        .find(|&(id, _)| id == selected)
                        .map(|(id, link)| (id, *link))
                });
                if let Some((id, cable)) = cable {
                    ui.label(format!(
                        "{} · {:?} #{}",
                        tr(Text::Cable),
                        cable.medium,
                        id.get()
                    ));
                    for end in cable.ends {
                        if let Some(node) = self.workspace.topology.node(end.node) {
                            ui.label(format!(
                                "{} · {:?} {}",
                                node.name,
                                cable.medium,
                                end.port + 1
                            ));
                        }
                    }
                    if cable.medium == Medium::Copper {
                        use netlab_topology::CopperWiring;
                        let mut wiring = cable.copper_wiring;
                        let label = |wiring| {
                            tr(match wiring {
                                CopperWiring::Auto => Text::EthernetAuto,
                                CopperWiring::StraightThrough => Text::CopperStraight,
                                CopperWiring::Crossover => Text::CopperCrossover,
                            })
                        };
                        ui.label(tr(Text::CopperWiring));
                        egui::ComboBox::from_id_salt(("copper-wiring", id.get()))
                            .selected_text(label(wiring))
                            .show_ui(ui, |ui| {
                                for choice in [
                                    CopperWiring::Auto,
                                    CopperWiring::StraightThrough,
                                    CopperWiring::Crossover,
                                ] {
                                    ui.selectable_value(&mut wiring, choice, label(choice));
                                }
                            });
                        if wiring != cable.copper_wiring {
                            self.workspace
                                .change(Change::SetCopperWiring { link: id, wiring });
                        }
                    }
                    if let Some(state) = self
                        .workspace
                        .topology
                        .connected_state(&cable, cable.ends[0])
                    {
                        ui.label(tr(link_state_label(state)));
                    }
                    if ui.button(tr(Text::Disconnect)).clicked() {
                        self.workspace.change(Change::Disconnect(id));
                        self.selected_cable = None;
                    }
                } else if let Some(id) = self.workspace.selected {
                    if let Some(node) = self.workspace.topology.node(id) {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                node.name,
                                tr(Kind::from(node.profile).label())
                            ))
                            .strong(),
                        );
                        let profile = node.profile;
                        let node_name = node.name.clone();
                        let mut powered = self.workspace.topology.powered(id).unwrap_or_default();
                        if ui.checkbox(&mut powered, tr(Text::DevicePowered)).changed() {
                            let previous = self.workspace.topology.clone();
                            if self.workspace.topology.set_power(id, powered).is_ok() {
                                self.workspace.record_if_changed(previous);
                            }
                        }
                        ui.add_space(6.0);
                        if ui.button(tr(Text::Separate)).clicked() {
                            self.device_windows.insert(id);
                            self.focus_device_window = Some(id);
                        }
                        if ui.button(tr(Text::RenameDevice)).clicked() {
                            self.rename = Some((id, node_name));
                        }
                        if ui.button(tr(Text::DuplicateDevice)).clicked() {
                            self.notice =
                                (!self.workspace.duplicate(id)).then_some(Text::QueueError);
                        }
                        ui.separator();
                        ui.label(tr(if self.pending_port.is_some() {
                            Text::PickPort
                        } else {
                            Text::ConnectPort
                        }));
                        if self.pending_port.is_some() && ui.button(tr(Text::CancelLink)).clicked()
                        {
                            self.pending_port = None;
                        }
                        let mut connect = None;
                        let mut disconnect = None;
                        for (port, &medium) in profile.ports().iter().enumerate() {
                            let end = Endpoint {
                                node: id,
                                port: port as u16,
                            };
                            let label = format!("{medium:?} {}", port + 1);
                            if self.workspace.topology.is_port_free(end) {
                                if ui.button(label).clicked() {
                                    connect = Some(end);
                                }
                            } else if let Some((link, _)) = self
                                .workspace
                                .topology
                                .links()
                                .find(|(_, link)| link.ends.contains(&end))
                                && ui
                                    .button(format!("{label} · {}", tr(Text::Disconnect)))
                                    .clicked()
                            {
                                connect = None;
                                disconnect = Some(link);
                            }
                        }
                        if let Some(link) = disconnect {
                            self.workspace.change(Change::Disconnect(link));
                        }
                        if let Some(end) = connect {
                            if let Some(a) = self.pending_port {
                                if self.workspace.change(Change::Connect {
                                    a,
                                    b: end,
                                    cable: None,
                                }) {
                                    self.pending_port = None;
                                    self.notice = None;
                                } else {
                                    self.notice = Some(Text::CableRejected);
                                }
                            } else {
                                self.pending_port = Some(end);
                            }
                        }
                        if matches!(profile, Profile::Computer | Profile::Server) {
                            if !self
                                .ipv4_edit
                                .as_ref()
                                .is_some_and(|(node, ..)| *node == id)
                            {
                                self.ipv4_edit =
                                    Some((id, ConfigDraft::default(), ConfigDraft::default()));
                            }
                            if let Some((_, draft, gateway)) = &mut self.ipv4_edit {
                                ui.separator();
                                pc::show_ip_config(
                                    ui,
                                    &mut self.workspace,
                                    id,
                                    draft,
                                    gateway,
                                    self.locale,
                                );
                            }
                        }
                        if profile == Profile::Router {
                            self.route_draft
                                .show(ui, &mut self.workspace, id, self.locale);
                            self.rip_draft
                                .show(ui, &mut self.workspace, id, self.locale);
                        }
                        ui.collapsing(tr(Text::Config), |ui| {
                            if matches!(profile, Profile::Router | Profile::Switch) {
                                let draft = self.hostname_drafts.entry(id).or_default();
                                draft.update(
                                    self.workspace
                                        .topology
                                        .device_hostname(id, false)
                                        .unwrap_or("")
                                        .into(),
                                );
                                if draft.show(ui, self.locale, Text::DeviceHostname, 63) {
                                    let previous = self.workspace.topology.clone();
                                    let value = draft.input.trim();
                                    draft.invalid = self
                                        .workspace
                                        .topology
                                        .set_running_hostname(
                                            id,
                                            (!value.is_empty()).then(|| value.to_owned()),
                                        )
                                        .is_err();
                                    if !draft.invalid {
                                        self.workspace.record_if_changed(previous);
                                    }
                                }
                            }

                            for (port, &medium) in profile.ports().iter().enumerate() {
                                let endpoint = Endpoint {
                                    node: id,
                                    port: port as u16,
                                };
                                let Some(mut enabled) =
                                    self.workspace.topology.enabled(endpoint, false)
                                else {
                                    continue;
                                };
                                let startup = self
                                    .workspace
                                    .topology
                                    .enabled(endpoint, true)
                                    .unwrap_or_default();
                                ui.horizontal(|ui| {
                                    ui.label(format!("{medium:?} {}", port + 1));
                                    if ui
                                        .checkbox(&mut enabled, tr(Text::RunningEnabled))
                                        .changed()
                                    {
                                        let previous = self.workspace.topology.clone();
                                        let _ = self
                                            .workspace
                                            .topology
                                            .set_running_port(endpoint, enabled);
                                        self.workspace.record_if_changed(previous);
                                    }
                                    ui.label(tr(if startup {
                                        Text::StartupEnabled
                                    } else {
                                        Text::StartupDisabled
                                    }));
                                });
                                if let Some(state) = self.workspace.topology.link_state(endpoint) {
                                    ui.label(tr(link_state_label(state)));
                                }
                                if self.workspace.topology.permits_interface_ipv4(endpoint) {
                                    ui.push_id(("interface-ipv4", id.get(), port), |ui| {
                                        let draft =
                                            self.interface_drafts.entry(endpoint).or_default();
                                        draft.update(format_ipv4(
                                            self.workspace.topology.interface_ipv4(endpoint, false),
                                        ));
                                        if let Some(name) = netlab_device_cli::interface_name(
                                            profile,
                                            endpoint.port,
                                        ) {
                                            ui.weak(name);
                                        }
                                        if draft.show(ui, self.locale, Text::InterfaceAddress, 24) {
                                            let previous = self.workspace.topology.clone();
                                            draft.invalid = parse_ipv4(&draft.input)
                                                .and_then(|value| {
                                                    self.workspace
                                                        .topology
                                                        .set_running_interface_ipv4(endpoint, value)
                                                        .map_err(|_| ())
                                                })
                                                .is_err();
                                            if !draft.invalid {
                                                self.workspace.record_if_changed(previous);
                                            }
                                        }
                                    });
                                }

                                if let Some(settings) =
                                    self.workspace.topology.copper_settings(endpoint, false)
                                {
                                    ui.push_id(("ethernet", id.get(), port), |ui| {
                                        ui.collapsing(tr(Text::Ethernet), |ui| {
                                            let updated =
                                                copper_settings_editor(ui, self.locale, settings);
                                            if updated != settings {
                                                let previous = self.workspace.topology.clone();
                                                if self
                                                    .workspace
                                                    .topology
                                                    .set_running_copper(endpoint, updated)
                                                    .is_ok()
                                                {
                                                    self.workspace.record_if_changed(previous);
                                                }
                                            }
                                        });
                                    });
                                }
                                if let Some(serial) =
                                    self.workspace.topology.serial_status(endpoint)
                                {
                                    if serial.role == netlab_topology::SerialRole::Dce {
                                        ui.label(tr(Text::SerialDce));
                                        let mut rate = serial.clock_bps;
                                        let label = |value: Option<u32>| {
                                            value.map_or_else(
                                                || tr(Text::SerialClockOff).to_owned(),
                                                |rate| format!("{rate} bps"),
                                            )
                                        };
                                        egui::ComboBox::from_id_salt((
                                            "serial-clock",
                                            id.get(),
                                            port,
                                        ))
                                        .selected_text(label(rate))
                                        .show_ui(
                                            ui,
                                            |ui| {
                                                ui.selectable_value(&mut rate, None, label(None));
                                                for value in
                                                    netlab_topology::SERIAL_CLOCK_RATES.map(Some)
                                                {
                                                    ui.selectable_value(
                                                        &mut rate,
                                                        value,
                                                        label(value),
                                                    );
                                                }
                                            },
                                        );
                                        if rate != serial.clock_bps {
                                            let previous = self.workspace.topology.clone();
                                            if self
                                                .workspace
                                                .topology
                                                .set_running_clock(endpoint, rate)
                                                .is_ok()
                                            {
                                                self.workspace.record_if_changed(previous);
                                                self.serial_result = None;
                                            }
                                        }
                                    } else {
                                        ui.label(format!(
                                            "{} · {}",
                                            tr(Text::SerialDte),
                                            serial.clock_bps.map_or_else(
                                                || tr(Text::SerialClockOff).to_owned(),
                                                |rate| format!("{rate} bps")
                                            )
                                        ));
                                    }
                                    if ui.button(tr(Text::SerialTry)).clicked() {
                                        self.serial_result = Some((
                                            endpoint,
                                            netlab_packet_core::serial::transfer(
                                                &self.workspace.topology,
                                                endpoint,
                                                64,
                                            ),
                                        ));
                                    }
                                    if let Some((at, result)) = &self.serial_result
                                        && *at == endpoint
                                    {
                                        let summary = match result {
                                            Ok(receipt) => format!(
                                                "{} · {} B · {} µs → {}:{}",
                                                tr(Text::SerialLast),
                                                receipt.bytes,
                                                receipt.delivered_at.0 * MICROS_PER_TICK,
                                                receipt.peer.node.get(),
                                                receipt.peer.port + 1
                                            ),
                                            Err(netlab_packet_core::serial::Error::LinkDown(
                                                state,
                                            )) => format!(
                                                "{} · {}",
                                                tr(Text::SerialTransferError),
                                                tr(link_state_label(*state))
                                            ),
                                            Err(_) => tr(Text::SerialTransferError).to_owned(),
                                        };
                                        ui.label(summary);
                                    }
                                }
                            }
                            if ui.button(tr(Text::SaveStartup)).clicked() {
                                let previous = self.workspace.topology.clone();
                                let _ = self.workspace.topology.copy_running_to_startup(id);
                                self.workspace.record_if_changed(previous);
                            }
                            if ui.button(tr(Text::RestoreStartup)).clicked() {
                                let previous = self.workspace.topology.clone();
                                let _ = self.workspace.topology.restore_startup(id);
                                self.ipv4_edit = None;
                                self.workspace.record_if_changed(previous);
                            }
                        });
                        if ui.button(tr(Text::RemoveDevice)).clicked() {
                            if self.pending_port.is_some_and(|end| end.node == id) {
                                self.pending_port = None;
                            }
                            self.workspace.remove(id);
                        }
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

    fn file_action(&mut self, action: FileAction) {
        if self.workspace.dirty {
            self.pending_file = Some(action);
        } else {
            self.apply_file_action(action);
        }
    }

    fn apply_file_action(&mut self, action: FileAction) {
        let (ws, path, migrated_source) = match action {
            FileAction::Quit => {
                self.recovery.clear_current();
                self.allow_close = true;
                return;
            }
            FileAction::New => (Workspace::new(), None, None),
            FileAction::Recover => {
                let Some(topology) = self
                    .recovery
                    .candidate()
                    .and_then(|path| netlab_project_format::open(path).ok())
                    .map(|opened| opened.project)
                else {
                    self.notice = Some(Text::FileError);
                    return;
                };
                let Some(mut ws) = Workspace::with_topology(topology) else {
                    self.notice = Some(Text::FileError);
                    return;
                };
                ws.dirty = true;
                (ws, None, None)
            }
            FileAction::Open => {
                let Some(path) = open_dialog() else {
                    return;
                };
                let result = netlab_project_format::open(&path);
                match result.ok().and_then(|opened| {
                    let migrated = opened.migrated;
                    Workspace::with_topology(opened.project).map(|ws| (ws, migrated))
                }) {
                    Some((ws, true)) => (ws, None, Some(path)),
                    Some((ws, false)) => (ws, Some(path), None),
                    None => {
                        self.notice = Some(Text::FileError);
                        return;
                    }
                }
            }
        };
        self.recovery.clear_current();
        if matches!(action, FileAction::Recover) {
            self.recovery.adopt(&ws.topology);
        }
        self.workspace = ws;
        self.route_draft = Default::default();
        self.rip_draft = Default::default();
        self.serial_result = None;
        self.ipv4_edit = None;
        self.lab_report = None;
        self.pdu_session = None;
        self.pdu_playback = None;
        self.pdu_filter = EventFilter::default();
        self.pdu_source = None;
        self.pdu_target = None;
        self.pdu_event = None;
        self.echo_destination.clear();
        self.echo_size = "32".into();
        self.echo_invalid_size = false;
        self.echo_invalid_destination = false;
        self.drag = None;
        self.zoom = 1.0;
        self.path = path;
        self.migrated_source = migrated_source;
        self.device_windows.clear();
        self.focus_device_window = None;
        self.terminals.clear();
        self.vlan_drafts.clear();
        self.computers.clear();
        self.servers.clear();
        self.hostname_drafts.clear();
        self.interface_drafts.clear();
        self.pending_port = None;
        self.selected_cable = None;
        self.rename = None;
        self.notice = if matches!(action, FileAction::Recover) {
            Some(Text::Recovered)
        } else if self.migrated_source.is_some() {
            Some(Text::Migrated)
        } else {
            self.path.as_ref().map(|_| Text::Opened)
        };
    }

    fn save(&mut self, choose_path: bool) {
        let path = if choose_path || self.path.is_none() {
            let Some(mut path) = save_dialog() else {
                return;
            };
            if path.extension().is_none() {
                path.set_extension("cnl");
            }
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("cnl"))
            {
                self.notice = Some(Text::FileError);
                return;
            }
            path
        } else if let Some(path) = &self.path {
            path.clone()
        } else {
            return;
        };
        if self.migrated_source.as_ref().is_some_and(|source| {
            *source == path
                || source
                    .canonicalize()
                    .ok()
                    .is_some_and(|source| path.canonicalize().is_ok_and(|target| source == target))
        }) {
            self.notice = Some(Text::OriginalProtected);
            return;
        }
        match netlab_project_format::save(&path, &self.workspace.topology) {
            Ok(()) => {
                self.workspace.dirty = false;
                self.recovery.clear_current();
                self.path = Some(path);
                self.notice = Some(Text::Saved);
            }
            Err(_) => self.notice = Some(Text::FileError),
        }
    }

    fn canvas(&mut self, ctx: &Context) {
        let tr = |key| self.locale.get(key);
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(Text::Workspace));
                ui.separator();
                let enabled = self.drag.is_none();
                if ui
                    .add_enabled(enabled, egui::Button::new("−"))
                    .on_hover_text(tr(Text::ZoomOut))
                    .clicked()
                {
                    self.zoom = (self.zoom / 1.25).clamp(0.5, 2.0);
                }
                if ui
                    .add_enabled(
                        enabled,
                        egui::Button::new(format!("{:.0}%", self.zoom * 100.0)),
                    )
                    .on_hover_text(tr(Text::ResetZoom))
                    .clicked()
                {
                    self.zoom = 1.0;
                }
                if ui
                    .add_enabled(enabled, egui::Button::new("+"))
                    .on_hover_text(tr(Text::ZoomIn))
                    .clicked()
                {
                    self.zoom = (self.zoom * 1.25).clamp(0.5, 2.0);
                }
            });
            ui.label(tr(Text::CanvasHint));
            ui.add_space(8.0);
            let scale = self.zoom;
            let tile_size = egui::vec2(122.0, 54.0) * scale;
            let scene = ui.visuals().extreme_bg_color;
            let grid = ui.visuals().widgets.noninteractive.bg_stroke.color;
            egui::Frame::new()
                .fill(scene)
                .inner_margin(8)
                .show(ui, |ui| {
                    let mut move_to = None;
                    egui::ScrollArea::both()
                        .id_salt("canvas")
                        .scroll_source(
                            egui::scroll_area::ScrollSource::SCROLL_BAR
                                | egui::scroll_area::ScrollSource::MOUSE_WHEEL,
                        )
                        .show(ui, |ui| {
                            let mut nodes = self.workspace.topology.nodes().peekable();
                            let empty = nodes.peek().is_none();
                            let extents = self.workspace.topology.nodes().fold(
                                (0, 0, 0, 0),
                                |(min_x, min_y, max_x, max_y), (_, node)| {
                                    (
                                        min_x.min(node.position.x),
                                        min_y.min(node.position.y),
                                        max_x.max(node.position.x),
                                        max_y.max(node.position.y),
                                    )
                                },
                            );
                            let (min_x, min_y, max_x, max_y) = extents;
                            let width = ui
                                .available_width()
                                .max(((max_x as f32 - min_x as f32) + 154.0) * scale);
                            let height = ui
                                .available_height()
                                .max(((max_y as f32 - min_y as f32) + 76.0) * scale);
                            let (response, painter) =
                                ui.allocate_painter(Vec2::new(width, height), Sense::hover());
                            let rect = response.rect;
                            let clipped = rect.intersect(painter.clip_rect());
                            if !clipped.is_positive() {
                                return;
                            }
                            let to_screen = |p: Position| {
                                rect.min
                                    + egui::vec2(
                                        p.x as f32 - min_x as f32,
                                        p.y as f32 - min_y as f32,
                                    ) * scale
                            };
                            if self.pending_file.is_none() {
                                let events = ui.input(|input| input.events.clone());
                                for event in events {
                                    match event {
                                        egui::Event::PointerButton {
                                            pos,
                                            button: egui::PointerButton::Primary,
                                            pressed: true,
                                            ..
                                        } if clipped.contains(pos)
                                            && ui.ctx().layer_id_at(pos) == Some(ui.layer_id()) =>
                                        {
                                            self.drag = self
                                                .workspace
                                                .topology
                                                .nodes()
                                                .filter(|(_, node)| {
                                                    egui::Rect::from_min_size(
                                                        to_screen(node.position),
                                                        tile_size,
                                                    )
                                                    .contains(pos)
                                                })
                                                .last()
                                                .map(|(node, data)| DeviceDrag {
                                                    node,
                                                    origin: data.position,
                                                    pointer: pos,
                                                    preview: None,
                                                    scale,
                                                });
                                            if let Some(drag) = self.drag {
                                                self.workspace.selected = Some(drag.node);
                                                self.selected_cable = None;
                                            }
                                        }
                                        egui::Event::PointerButton {
                                            pos,
                                            button: egui::PointerButton::Primary,
                                            pressed: false,
                                            ..
                                        } => {
                                            if let Some(drag) = self.drag.take()
                                                && (drag.pointer.distance(pos) >= 4.0
                                                    || drag.preview.is_some())
                                            {
                                                move_to = Some((drag.node, drag.position(pos)));
                                            }
                                        }
                                        egui::Event::PointerMoved(pos) => {
                                            if let Some(drag) = &mut self.drag
                                                && (drag.pointer.distance(pos) >= 4.0
                                                    || drag.preview.is_some())
                                            {
                                                drag.preview = Some(drag.position(pos));
                                            }
                                        }
                                        egui::Event::PointerGone
                                        | egui::Event::WindowFocused(false) => {
                                            self.drag = None;
                                        }
                                        _ => {}
                                    }
                                }
                            } else {
                                self.drag = None;
                            }
                            let position = |id, fallback| {
                                self.drag
                                    .filter(|drag| drag.node == id)
                                    .and_then(|drag| drag.preview)
                                    .or_else(|| {
                                        move_to.filter(|(node, _)| *node == id).map(|(_, p)| p)
                                    })
                                    .unwrap_or(fallback)
                            };
                            let grid_start =
                                rect.min + ((clipped.min - rect.min) / 22.0).ceil() * 22.0;
                            for row in 0..=(clipped.height() / 22.0) as usize {
                                for col in 0..=(clipped.width() / 22.0) as usize {
                                    painter.circle_filled(
                                        grid_start
                                            + egui::vec2(col as f32 * 22.0, row as f32 * 22.0),
                                        0.8,
                                        grid.gamma_multiply(0.55),
                                    );
                                }
                            }
                            if empty {
                                painter.text(
                                    clipped.center(),
                                    Align2::CENTER_CENTER,
                                    tr(Text::Empty),
                                    FontId::proportional(16.0),
                                    ui.visuals().text_color(),
                                );
                            }
                            for (id, link) in self.workspace.topology.links() {
                                let [a_end, b_end] = link.ends;
                                if let (Some(a), Some(b)) = (
                                    self.workspace.topology.node(a_end.node),
                                    self.workspace.topology.node(b_end.node),
                                ) {
                                    let offset = tile_size * 0.5;
                                    let disabled = self
                                        .workspace
                                        .topology
                                        .connected_state(link, a_end)
                                        .is_some_and(|status| {
                                            status != netlab_topology::LinkState::Up
                                        });
                                    let color = if disabled {
                                        ui.visuals().widgets.inactive.fg_stroke.color
                                    } else {
                                        match link.medium {
                                            Medium::Copper => Color32::from_rgb(58, 158, 133),
                                            Medium::Serial => Color32::from_rgb(191, 131, 56),
                                            Medium::Console => Color32::from_rgb(117, 128, 194),
                                        }
                                    };
                                    let a_point =
                                        to_screen(position(a_end.node, a.position)) + offset;
                                    let b_point =
                                        to_screen(position(b_end.node, b.position)) + offset;
                                    let selected = self.selected_cable == Some(id);
                                    painter.line_segment(
                                        [a_point, b_point],
                                        Stroke::new(
                                            if selected { 3.5_f32 } else { 2.0_f32 },
                                            color,
                                        ),
                                    );
                                    let label = (a_point + (b_point - a_point) * 0.5)
                                        + egui::vec2(0.0, -17.0);
                                    let badge = egui::Rect::from_center_size(
                                        label,
                                        egui::vec2((16.0 * scale).clamp(8.0, 25.0), 19.0),
                                    );
                                    let in_node = [(a_end.node, a), (b_end.node, b)]
                                        .into_iter()
                                        .any(|(node_id, node)| {
                                            egui::Rect::from_min_size(
                                                to_screen(position(node_id, node.position)),
                                                tile_size,
                                            )
                                            .intersects(badge)
                                        });
                                    if clipped.intersects(badge) && !in_node {
                                        let caption = format!("{}", id.get());
                                        let button = ui
                                            .put(
                                                badge,
                                                egui::Button::new(
                                                    RichText::new(caption).size(10.0),
                                                )
                                                .selected(selected),
                                            )
                                            .on_hover_text(format!(
                                                "{} · {:?} · {}:{} ↔ {}:{}",
                                                tr(Text::Cable),
                                                link.medium,
                                                a.name,
                                                a_end.port + 1,
                                                b.name,
                                                b_end.port + 1
                                            ));
                                        if button.clicked() && self.pending_file.is_none() {
                                            self.selected_cable = Some(id);
                                            self.workspace.selected = None;
                                        }
                                    }
                                }
                            }
                            for (id, node) in nodes {
                                let kind = Kind::from(node.profile);
                                let card = egui::Rect::from_min_size(
                                    to_screen(position(id, node.position)),
                                    tile_size,
                                );
                                if !card.intersects(clipped) {
                                    continue;
                                }
                                let tile = ui.interact(
                                    card,
                                    ui.id().with(("device", id.get())),
                                    Sense::click_and_drag(),
                                );
                                if tile.clicked() || tile.drag_started() {
                                    self.workspace.selected = Some(id);
                                }
                                if tile.double_clicked() {
                                    self.device_windows.insert(id);
                                    self.focus_device_window = Some(id);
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
                                    card.left_center() + egui::vec2(10.0 * scale, 0.0),
                                    2.5 * scale,
                                    kind.color(),
                                );
                                painter.with_clip_rect(card.shrink(5.0)).text(
                                    card.center() + egui::vec2(4.0 * scale, 0.0),
                                    Align2::CENTER_CENTER,
                                    &node.name,
                                    FontId::proportional((11.0 * scale).max(8.0)),
                                    ui.visuals().text_color(),
                                );
                            }
                        });
                    if let Some((node, position)) = move_to
                        && self
                            .workspace
                            .topology
                            .node(node)
                            .is_some_and(|old| old.position != position)
                    {
                        self.workspace.change(Change::Move { node, position });
                    }
                });
        });
    }
}

#[cfg(target_os = "macos")]
fn open_dialog() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("CardBoard NetLab", &["cnl"])
        .pick_file()
}
#[cfg(not(target_os = "macos"))]
fn open_dialog() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "macos")]
fn save_dialog() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("CardBoard NetLab", &["cnl"])
        .set_file_name("project.cnl")
        .save_file()
}
#[cfg(not(target_os = "macos"))]
fn save_dialog() -> Option<PathBuf> {
    None
}

fn copper_settings_editor(
    ui: &mut egui::Ui,
    locale: Locale,
    mut config: netlab_topology::CopperSettings,
) -> netlab_topology::CopperSettings {
    use netlab_topology::{COPPER_SPEEDS, Duplex};
    let label_speed = |speed| {
        if speed == 0 {
            locale.get(Text::EthernetAuto).into()
        } else {
            format!("{speed} Mbps")
        }
    };
    let mut auto_mdix = !config.fixed_mdi;
    if ui
        .checkbox(&mut auto_mdix, locale.get(Text::AutoMdix))
        .changed()
    {
        config.fixed_mdi = !auto_mdix;
    }
    ui.label(locale.get(Text::EthernetSpeed));
    egui::ComboBox::from_id_salt("speed")
        .selected_text(label_speed(config.speed_mbps))
        .show_ui(ui, |ui| {
            for speed in COPPER_SPEEDS {
                if speed != 1000 || config.duplex != Duplex::Half {
                    ui.selectable_value(&mut config.speed_mbps, speed, label_speed(speed));
                }
            }
        });
    let label_duplex = |duplex| {
        locale.get(match duplex {
            Duplex::Auto => Text::EthernetAuto,
            Duplex::Half => Text::EthernetHalf,
            Duplex::Full => Text::EthernetFull,
        })
    };
    ui.label(locale.get(Text::EthernetDuplex));
    egui::ComboBox::from_id_salt("duplex")
        .selected_text(label_duplex(config.duplex))
        .show_ui(ui, |ui| {
            for duplex in [Duplex::Auto, Duplex::Half, Duplex::Full] {
                if duplex != Duplex::Half || config.speed_mbps != 1000 {
                    ui.selectable_value(&mut config.duplex, duplex, label_duplex(duplex));
                }
            }
        });
    ui.horizontal_wrapped(|ui| {
        ui.label("MTU");
        ui.add(
            egui::DragValue::new(&mut config.mtu)
                .range(68..=1500)
                .suffix(" B"),
        );
    });
    config
}

fn link_state_label(state: netlab_topology::LinkState) -> Text {
    use netlab_topology::LinkState;
    match state {
        LinkState::Up => Text::OperUp,
        LinkState::Disconnected => Text::OperDisconnected,
        LinkState::AdminDown => Text::OperLocalDisabled,
        LinkState::PeerAdminDown => Text::OperPeerDisabled,
        LinkState::SerialNeedsClock => Text::OperSerialClock,
        LinkState::PowerOff => Text::OperPowerOff,
        LinkState::PeerPowerOff => Text::OperPeerPowerOff,
        LinkState::SpeedMismatch => Text::OperSpeedMismatch,
        LinkState::DuplexMismatch => Text::OperDuplexMismatch,
        LinkState::WiringMismatch => Text::OperWiringMismatch,
    }
}

fn format_ipv4(value: Option<netlab_topology::HostIpv4>) -> String {
    value.map_or_else(String::new, |ip| {
        format!("{}/{}", ip.address(), ip.prefix())
    })
}

fn parse_ipv4(input: &str) -> Result<Option<netlab_topology::HostIpv4>, ()> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    let (address, prefix) = input.split_once('/').ok_or(())?;
    netlab_topology::HostIpv4::new(
        address.trim().parse().map_err(|_| ())?,
        prefix.trim().parse().map_err(|_| ())?,
    )
    .map(Some)
    .map_err(|_| ())
}

fn pick_pdu_device(
    ui: &mut egui::Ui,
    label: &str,
    placeholder: &str,
    devices: &[(NodeId, &str, std::net::Ipv4Addr)],
    selected: &mut Option<NodeId>,
    exclude: Option<NodeId>,
) {
    let choice = devices
        .iter()
        .find(|&&(id, ..)| Some(id) == *selected)
        .map_or_else(
            || placeholder.to_owned(),
            |&(_, name, ip)| format!("{name} · {ip}"),
        );
    ui.label(label);
    egui::ComboBox::from_id_salt(("pdu-device", exclude.is_some(), label))
        .selected_text(choice)
        .width(230.0)
        .show_ui(ui, |ui| {
            for &(id, name, ip) in devices {
                if Some(id) != exclude {
                    ui.selectable_value(selected, Some(id), format!("{name} · {ip}"));
                }
            }
        });
}

fn packet_headers(ui: &mut egui::Ui, locale: Locale, action: netlab_packet_core::Action) {
    use netlab_packet_core::Action;
    let headers = match action {
        Action::Sent { headers, .. } | Action::Received { headers, .. } => headers,
        _ => return,
    };
    let mac = |bytes: [u8; 6]| bytes.map(|b| format!("{b:02x}")).join(":");
    let (source_mac, target_mac) = headers.macs();
    let (source_ip, target_ip) = headers.addresses();
    ui.monospace(format!(
        "Ethernet II 0x{:04X} · {} → {}",
        headers.ethernet_type(),
        mac(source_mac),
        mac(target_mac),
    ));
    if let Some(id) = headers.vlan() {
        ui.monospace(format!("802.1Q · VLAN {}", u16::from(id)));
    }
    if let Some((ttl, length)) = headers.ipv4() {
        ui.monospace(format!(
            "IPv4 {source_ip} → {target_ip} · TTL {ttl} · {length} B"
        ));
    } else {
        ui.monospace(format!("ARP {source_ip} → {target_ip}"));
    }
    ui.collapsing(locale.get(Text::PduHeaderBytes), |ui| {
        for line in headers.bytes().chunks(14) {
            let code = line
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            ui.monospace(code);
        }
    });
}

fn lab_trace(locale: Locale, entry: &netlab_packet_core::Entry) -> String {
    use netlab_packet_core::{Action, Protocol, TcpFlags};
    let location = |port: Endpoint| format!("{}:{}", port.node.get(), port.port + 1);
    let tr = |key| locale.get(key);
    let flags = |flags| match flags {
        TcpFlags::Syn => "SYN",
        TcpFlags::SynAck => "SYN/ACK",
        TcpFlags::Ack => "ACK",
        TcpFlags::FinAck => "FIN/ACK",
        TcpFlags::ResetAck => "RST/ACK",
    };
    let protocol_name = |protocol| match protocol {
        Protocol::ArpRequest => "ARP request".into(),
        Protocol::ArpReply => "ARP reply".into(),
        Protocol::EchoRequest => "ICMP echo request".into(),
        Protocol::EchoReply => "ICMP echo reply".into(),
        Protocol::TimeExceeded => "ICMP time exceeded".into(),
        Protocol::Udp {
            source,
            destination,
        } => format!("UDP :{source} → :{destination}"),
        Protocol::Tcp(header) => format!(
            "TCP {} :{} → :{}",
            flags(header.flags),
            header.source,
            header.destination
        ),
    };
    let detail = match entry.action {
        Action::Sent {
            from, to, protocol, ..
        } => format!(
            "{} · {} · {} → {}",
            protocol_name(protocol),
            tr(Text::TraceSent),
            location(from),
            location(to)
        ),
        Action::Received { at, protocol, .. } => format!(
            "{} · {} · {}",
            protocol_name(protocol),
            tr(Text::TraceReceived),
            location(at)
        ),
        Action::DatagramDelivered { at, port, bytes } => {
            format!("UDP :{port} · {bytes} B · {}", location(at))
        }
        Action::DhcpMessage { at, message } => {
            format!("DHCP {message:?} · {}", location(at))
        }
        Action::DhcpRetry { at, attempt } => {
            format!(
                "{} {} · {}",
                tr(Text::TraceDhcpRetry),
                attempt,
                location(at)
            )
        }
        Action::TcpRetry { at, attempt } => {
            format!("{} {} · {}", tr(Text::TraceTcpRetry), attempt, location(at))
        }
        Action::TcpAccepted { at, header, bytes } => {
            format!(
                "TCP {} · SEQ {} · ACK {} · {bytes} B · {}",
                flags(header.flags),
                header.sequence,
                header.acknowledgment,
                location(at)
            )
        }
        Action::ArpRetry { at, attempt } => {
            format!("{} {} · {}", tr(Text::TraceArpRetry), attempt, location(at))
        }
        Action::Learned { at } => format!("{} · {}", tr(Text::TraceLearned), location(at)),
        Action::Dropped { at, reason } => {
            format!("{} · {reason:?} · {}", tr(Text::TraceDropped), location(at))
        }
        Action::Complete { at, rtt } => {
            format!("{} · {} · RTT={}", tr(Text::TraceDone), location(at), rtt.0)
        }
    };
    format!("{:>3}  {detail}", entry.time.0)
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
        if self.workspace.dirty
            && !self.allow_close
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.pending_file = Some(FileAction::Quit);
        }

        let redo = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
        if ctx.input_mut(|input| input.consume_key(redo, Key::Z)) {
            self.history(true);
        } else if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, Key::Z)) {
            self.history(false);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, Key::S)) {
            self.save(false);
        }
        if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::F6)) {
            self.step();
        }
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("NETLAB").strong().size(22.0));
                ui.separator();
                ui.menu_button(self.locale.get(Text::File), |ui| {
                    if ui.button(self.locale.get(Text::New)).clicked() {
                        ui.close();
                        self.file_action(FileAction::New);
                    }
                    if ui.button(self.locale.get(Text::Open)).clicked() {
                        ui.close();
                        self.file_action(FileAction::Open);
                    }
                    if self.recovery.candidate().is_some()
                        && ui.button(self.locale.get(Text::RecoverDraft)).clicked()
                    {
                        ui.close();
                        self.file_action(FileAction::Recover);
                    }
                    if ui.button(self.locale.get(Text::Save)).clicked() {
                        ui.close();
                        self.save(false);
                    }
                    if ui.button(self.locale.get(Text::SaveAs)).clicked() {
                        ui.close();
                        self.save(true);
                    }
                    ui.separator();
                    if ui.button(self.locale.get(Text::CloseProject)).clicked() {
                        ui.close();
                        self.file_action(FileAction::New);
                    }
                    if ui.button(self.locale.get(Text::Quit)).clicked() {
                        ui.close();
                        self.file_action(FileAction::Quit);
                    }
                });
                for (redo, key, enabled) in [
                    (false, Text::Undo, !self.workspace.undo.is_empty()),
                    (true, Text::Redo, !self.workspace.redo.is_empty()),
                ] {
                    if ui
                        .add_enabled(enabled, egui::Button::new(self.locale.get(key)))
                        .clicked()
                    {
                        self.history(redo);
                    }
                }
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
                if ui.button(self.locale.get(Text::EchoLab)).clicked() {
                    self.lab_open = true;
                }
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
        self.ping_lab(ctx);
        let locale = self.locale;
        if let Some(action) = self.pending_file {
            egui::Window::new(locale.get(Text::Unsaved))
                .id(egui::Id::new("discard-project"))
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    if ui.button(locale.get(Text::Keep)).clicked() {
                        self.pending_file = None;
                    }
                    if ui.button(locale.get(Text::Discard)).clicked() {
                        self.pending_file = None;
                        self.apply_file_action(action);
                    }
                });
        }
        if let Some((id, label)) = &mut self.rename {
            let id = *id;
            let mut action = None;
            if self.pending_file.is_none() && self.workspace.topology.node(id).is_some() {
                egui::Window::new(locale.get(Text::RenameDevice))
                    .id(egui::Id::new("rename-device"))
                    .collapsible(false)
                    .resizable(false)
                    .show(ctx, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(label)
                                .hint_text(locale.get(Text::LabelField)),
                        );
                        if ui.button(locale.get(Text::Save)).clicked() {
                            action = Some(Some(label.clone()));
                        }
                        if ui.button(locale.get(Text::CancelEdit)).clicked() {
                            action = Some(None);
                        }
                    });
            } else {
                action = Some(None);
            }
            if let Some(action) = action {
                if let Some(name) = action {
                    if self.workspace.change(Change::Rename { node: id, name }) {
                        self.rename = None;
                        self.notice = None;
                    } else {
                        self.notice = Some(Text::LabelInvalid);
                    }
                } else {
                    self.rename = None;
                    self.notice = None;
                }
            }
        }
        if self.recovery.tick(
            ctx,
            self.workspace.dirty && !self.allow_close,
            &self.workspace.topology,
        ) {
            self.notice = Some(Text::RecoveryFailed);
        }
        if self.allow_close && !self.recovery.busy() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.terminals
            .retain(|id, _| self.workspace.topology.node(*id).is_some());
        self.hostname_drafts
            .retain(|id, _| self.workspace.topology.node(*id).is_some());
        self.interface_drafts
            .retain(|end, _| self.workspace.topology.node(end.node).is_some());
        let workspace = &mut self.workspace;
        let terminals = &mut self.terminals;
        self.vlan_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let vlan_drafts = &mut self.vlan_drafts;
        self.computers.retain(|&id, computer| {
            if workspace.topology.node(id).is_none() {
                return false;
            }
            computer.sync_console(workspace, id);
            true
        });
        self.servers
            .retain(|&id, _| workspace.topology.node(id).is_some());
        let servers = &mut self.servers;
        let computers = &mut self.computers;
        let focus = self.focus_device_window.take();
        self.device_windows.retain(|&id| {
            let Some(node) = workspace.topology.node(id) else {
                return false;
            };
            let name = node.name.clone();
            let supports_cli = matches!(node.profile, Profile::Router | Profile::Switch);
            let is_pc = node.profile == Profile::Computer;
            let is_server = node.profile == Profile::Server;
            let is_switch = node.profile == Profile::Switch;
            !ctx.show_viewport_immediate(
                egui::ViewportId::from_hash_of(("device", id.get())),
                egui::ViewportBuilder::default()
                    .with_title(&name)
                    .with_inner_size(if is_server {
                        [550.0, 430.0]
                    } else if supports_cli || is_pc {
                        [550.0, 410.0]
                    } else {
                        [350.0, 220.0]
                    })
                    .with_min_inner_size(if is_server {
                        [460.0, 270.0]
                    } else {
                        [0.0, 0.0]
                    }),
                |dialog, class| {
                    let mut close = dialog.input(|i| i.viewport().close_requested());
                    if focus == Some(id) && !close && class != egui::ViewportClass::Embedded {
                        dialog.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    let mut content = |ui: &mut egui::Ui| {
                        ui.heading(&name);
                        ui.label(format!("{} #{}", locale.get(Text::Device), id.get()));
                        if is_pc {
                            close |= computers
                                .entry(id)
                                .or_default()
                                .show(ui, workspace, id, locale);
                            return;
                        }
                        if is_server {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                close |= servers
                                    .entry(id)
                                    .or_default()
                                    .show(ui, workspace, id, locale);
                            });
                            return;
                        }
                        if supports_cli {
                            let terminal = terminals.entry(id).or_default();
                            let draft = is_switch.then(|| vlan_drafts.entry(id).or_default());
                            let mut tab = if draft.as_ref().is_some_and(|draft| draft.open) {
                                2
                            } else if terminal.config_open {
                                1
                            } else {
                                0
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.selectable_value(&mut tab, 0, locale.get(Text::DeviceTerminal));
                                ui.selectable_value(&mut tab, 1, locale.get(Text::ConfigTab));
                                if is_switch {
                                    ui.selectable_value(&mut tab, 2, locale.get(Text::VlanTab));
                                }
                                close |= ui.button(locale.get(Text::Close)).clicked();
                            });
                            ui.separator();
                            terminal.config_open = tab == 1;
                            if let Some(draft) = draft {
                                draft.open = tab == 2;
                                if draft.open {
                                    egui::ScrollArea::vertical().show(ui, |ui| {
                                        draft.show(ui, workspace, id, locale);
                                    });
                                    return;
                                }
                            }
                            if terminal.config_open {
                                terminal.configuration_ui(ui, workspace, id, locale);
                                return;
                            }
                            terminal.prompt_ui(ui, workspace, id, locale);
                        }
                        if !supports_cli {
                            close |= ui.button(locale.get(Text::Close)).clicked();
                        }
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
    #[test]
    fn terminal_changes_record_only_real_workspace_edits() {
        let mut ws = Workspace::new();
        ws.change(Change::Add {
            profile: Profile::Router,
            name: "Router".into(),
            position: Position { x: 0, y: 0 },
        });
        let id = ws.topology.nodes().next().unwrap().0;
        let mut term = DeviceTerminal::default();
        for line in [
            "enable", "conf t", "int g0/0", "shutdown", "shutdown", "invalid",
        ] {
            term.input = line.into();
            term.execute(&mut ws, id, Locale::En);
        }
        let port = Endpoint { node: id, port: 0 };
        assert_eq!(ws.topology.enabled(port, false), Some(false));
        assert!(ws.history(false));
        assert_eq!(ws.topology.enabled(port, false), Some(true));
        assert!(
            term.transcript
                .iter()
                .any(|line| line.contains("UnknownCommand"))
        );
        for _ in 0..110 {
            term.append("test".into());
        }
        assert_eq!(term.transcript.len(), 96);
        assert!(term.transcript.iter().all(|line| line == "test"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_editor_requires_valid_cidr_but_can_clear_it() {
        let ip = parse_ipv4("192.0.2.9 / 24").unwrap();
        assert_eq!(format_ipv4(ip), "192.0.2.9/24");
        assert_eq!(parse_ipv4(" "), Ok(None));
        assert!(parse_ipv4("192.0.2.9").is_err());
        assert!(parse_ipv4("192.0.2.9/99").is_err());
    }

    #[test]
    fn metal_backend_is_compiled_in() {
        assert!(wgpu::Instance::enabled_backend_features().contains(wgpu::Backends::METAL));
    }
    #[test]
    fn independent_projects_do_not_share_ports_or_runtime_queues() {
        let mut a = Workspace::new();
        let mut b = Workspace::new();
        assert!(a.add(Kind::Pc));
        assert!(b.add(Kind::Pc));
        assert_eq!(a.selected, b.selected);
        let port = Endpoint {
            node: a.selected.unwrap(),
            port: 0,
        };
        a.topology.set_running_port(port, false).unwrap();
        assert!(a.schedule());
        assert_eq!(b.topology.enabled(port, false), Some(true));
        assert_eq!(b.engine.step(), Step::Idle);
        assert!(matches!(a.engine.step(), Step::Event(_)));
    }

    #[test]
    fn duplicate_keeps_configuration_but_not_runtime_events() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let source = ws.selected.unwrap();
        let original = Endpoint {
            node: source,
            port: 0,
        };
        ws.topology.set_running_port(original, false).unwrap();
        ws.topology.copy_running_to_startup(source).unwrap();
        assert!(ws.schedule());
        assert!(ws.duplicate(source));
        let duplicate = ws.selected.unwrap();
        assert_ne!(source, duplicate);
        assert_eq!(
            ws.topology.enabled(
                Endpoint {
                    node: duplicate,
                    port: 0
                },
                true
            ),
            Some(false)
        );
        assert_eq!(ws.engine.snapshot().pending, 1);
        assert!(ws.history(false));
        assert!(ws.topology.node(duplicate).is_none());
        assert_eq!(ws.topology.enabled(original, true), Some(false));
    }

    #[test]
    fn moving_at_zoom_uses_world_units() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let drag = DeviceDrag {
            node: ws.selected.unwrap(),
            origin: Position { x: 16, y: 16 },
            pointer: egui::pos2(300.0, 100.0),
            preview: None,
            scale: 2.0,
        };
        assert_eq!(
            drag.position(egui::pos2(400.0, 60.0)),
            Position { x: 66, y: 0 }
        );
    }

    #[test]
    fn history_keeps_runtime_for_kept_nodes_and_does_not_recycle_ids() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.schedule());
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.history(false));
        assert!(ws.topology.node(switch).is_none());
        assert_eq!(ws.engine.snapshot().pending, 1);
        assert!(ws.history(true));
        assert!(ws.topology.node(switch).is_some());
        assert!(ws.history(false));
        assert!(ws.add(Kind::Router));
        assert!(ws.selected.unwrap() > switch);
        assert!(!ws.history(true));
        assert!(ws.topology.node(pc).is_some());
        assert!(matches!(ws.engine.step(), Step::Event(_)));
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
        assert_eq!(Locale::En.get(Kind::Switch.label()), "Switch");
        assert_eq!(Locale::Ru.get(Kind::Switch.label()), "Коммутатор");
        assert_eq!(ws.topology.node(id).unwrap().name, "Switch 01");
        assert_eq!(ws.selected, Some(id));
    }
}
