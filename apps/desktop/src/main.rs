#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
mod aaa_client_ui;
mod aggregation_monitor;
mod aggregation_ui;
mod appearance;
mod branding;
mod canvas_ui;
mod desktop_icons;
mod device_files_ui;
mod device_panels;
mod dhcp_relay_ui;
mod dhcp_snooping_ui;
mod dhcpv6_lease_ui;
mod dhcpv6_pool_ui;
mod dhcpv6_ui;
mod discovery_ui;
mod dtp_ui;
mod eigrp_ui;
mod equipment_ui;
mod file_compat;
mod firewall_monitor;
mod firewall_ui;
mod ftp_client_ui;
mod ftp_server_ui;
mod hsrp_ui;
mod ipv6_host;
mod ipv6_ui;
mod mail_client_ui;
mod mail_server_ui;
mod management_ui;
mod minimap;
mod nat_ui;
mod ntp_client_ui;
mod ospf_ui;
mod pc;
mod pdu_playback;
mod phone_boot;
mod physical_ui;
mod platform;
mod port_security_ui;
mod presentation;
mod preview_profile;
mod recovery;
mod remote_console_ui;
mod rip_ui;
mod ripng_ui;
mod route_ui;
mod router_config_ui;
mod schematic_clipboard;
mod service_visibility;
mod services;
mod snmp_client_ui;
mod spanning_tree_ui;
mod subinterface_ui;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
mod svg_export;
mod svi_ui;
mod syslog_client_ui;
mod terminal_ui;
mod tftp_client_ui;
mod tftp_ui;
mod topology_search;
mod vlan;
mod voip_ui;
mod vtp_ui;
mod wan;
mod web;
mod wireless_ui;
mod workspace_view;

use netlab_device_cli::settings::SettingEditor as _;
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
    time::Instant,
};

use eframe::egui::{self, Align2, Color32, Context, FontId, Key, RichText, Sense, Stroke, Vec2};
use netlab_project_format::Project;
use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, Limits, MICROS_PER_TICK, Snapshot, Step, Tick,
};
use netlab_topology::{
    Applied as Edit, Command as Change, CustomLayout, Endpoint, EquipmentModel, LinkEffects,
    LinkId, Medium, NimModule, NimSlot, NodeId, Position, Profile,
};
use std::path::PathBuf;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 710.0])
            .with_min_inner_size([760.0, 485.0])
            .with_icon(branding::window_icon()),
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
            #[cfg(target_os = "windows")]
            if !matches!(adapter.backend, wgpu::Backend::Dx12 | wgpu::Backend::Vulkan) {
                return Err(
                    std::io::Error::other("Direct3D 12 or Vulkan is required on Windows").into(),
                );
            }
            let backend = format!("{:?}", adapter.backend);
            eprintln!("NetLab renderer: {backend} ({})", adapter.name);
            let mut app = Desktop::new(&cc.egui_ctx, backend);
            app.workspace_view = workspace_view::Preference::system();
            app.appearance_settings = appearance::Preference::system();
            (app.dark, app.locale) = app.appearance_settings.choice();
            cc.egui_ctx.set_theme(if app.dark {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            });
            // Explicit startup file for repeatable classroom demos and native QA.
            // Use the normal bounded project loader and never overwrite the file.
            let mut args = std::env::args_os().skip(1);
            if args.next().is_some_and(|arg| arg == "--open")
                && let Some(path) = args.next()
            {
                app.queue_open(PathBuf::from(path));
                if args.next().is_some_and(|arg| arg == "--smoke-test") {
                    if app.path.is_none() {
                        return Err(
                            std::io::Error::other("Smoke test project failed to open").into()
                        );
                    }
                    app.smoke_frames = Some(2);
                }
            }
            Ok(Box::new(app))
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
    VtpCheck,
    VtpDirty,
    VtpUnchecked,
    VtpChecking,
    VtpFailed,
    VtpObservedOff,
    VtpNoServer,
    VtpOrigin,
    VtpRelay,
    VtpLearns,
    VtpConflict,
    VtpMore,
    VtpTitle,
    VtpLocal,
    VtpDomain,
    VtpOff,
    VtpServer,
    VtpClient,
    VtpTransparent,
    VtpNoDomain,
    VtpRunning,
    VtpHint,
    VtpInvalid,
    DtpTitle,
    DtpOff,
    DtpOffer,
    DtpAuto,
    DtpDesirable,
    DtpHint,
    DtpFallback,
    DtpBlocked,
    DtpCheck,
    DtpUnchecked,
    DtpChecking,
    DtpChecked,
    DtpNotSettled,
    DtpCheckFailed,
    DtpApplyFirst,
    DiscoveryTab,
    PortSecTab,
    SubifTab,
    SubifHint,
    SviHint,
    SviEnable,
    SviEnabled,
    SviDisabled,
    SviUp,
    SviMissing,
    SviNoPort,
    SviUnchecked,
    SviDuplicate,
    SviConflict,
    SubifEmpty,
    SubifAdd,
    SubifEdit,
    SubifRemove,
    SubifCancel,
    SubifStage,
    SubifIp,
    SubifDraft,
    SubifInvalidVlan,
    SubifInvalidIp,
    SubifDuplicate,
    SubifConflict,
    PortSecOnlyAccess,
    PortSecStale,
    PortSecOff,
    PortSecNoPort,
    PortSecEnable,
    PortSecMaximum,
    PortSecProtect,
    PortSecRestrict,
    PortSecShutdown,
    PortSecFixed,
    PortSecRemove,
    PortSecAdd,
    PortSecInvalid,
    PortSecApply,
    PortSecFailed,
    PortSecProbe,
    PortSecViolations,
    PortSecDisabled,
    PortSecRecover,
    PortSecRecovered,
    PortSecLearned,
    PortSecUnobserved,
    PortSecNoProbe,
    DiscoveryOn,
    DiscoveryOff,
    DiscoveryCdp,
    DiscoveryLldp,
    DiscoveryDeviceOff,
    DiscoveryOverrides,
    DiscoveryCdpPort,
    DiscoveryLldpSend,
    DiscoveryLldpReceive,
    DiscoveryPreview,
    DiscoveryHint,
    DiscoveryCheck,
    DiscoveryBusy,
    DiscoveryFailed,
    DiscoveryNone,
    DiscoveryEnableFirst,
    DiscoveryTtl,
    AggTab,
    AggStatic,
    AggPreview,
    AggPreviewHint,
    AggAdvance,
    AggFailed,
    AggActive,
    AggPending,
    AggNoLink,
    AggDown,
    AggPeerUngrouped,
    AggSplitPartners,
    AggModeMismatch,
    AggNoInitiator,
    AggHalfDuplex,
    AggVlanMismatch,
    AggLinkMismatch,
    AggUnavailableStatus,
    AggInfo,
    AggStartup,
    AggStale,
    AggGroup,
    AggMembers,
    AggRemove,
    AggUnavailable,
    AggAdd,
    AggDelete,
    AggDiscard,
    TreeTab,
    TreeMode,
    TreeDisabled,
    TreePriority,
    TreePathCost,
    TreeAutoCost,
    TreeRunning,
    TreeStartup,
    TreeDraftReplaced,
    TreePoweredOff,
    TreePreview,
    TreePreviewHint,
    TreeStart,
    TreeStep,
    TreeBusy,
    TreePreviewError,
    TreePreviewPartial,
    TreeRoot,
    TreeRole,
    TreePhase,
    TreeNotParticipating,
    TreeTime,
    TreeRoleRoot,
    TreeRoleEdge,
    TreeRoleDesignated,
    TreeRoleAlternate,
    TreeRoleUnmanaged,
    TreeDiscarding,
    TreeListening,
    TreeLearning,
    TreeForwarding,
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
    PduSerialIpv4,
    TraceSerialNextHop,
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
    TraceNatSource,
    TraceNatDestination,
    TraceNatUnavailable,
    TraceFirewallDenied,
    TraceDhcpUntrustedServerPort,
    TraceDhcpArpBindingMismatch,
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
    EquipmentModels,
    AddGenericL3,
    GenericL3Hint,
    CustomChassis,
    CustomRouter,
    CustomSwitch,
    CustomSerial,
    CustomFiber,
    CustomInvalid,
    CustomAdd,
    CustomPowerOff,
    CustomApply,
    CustomPortInUse,
    AddGenericFiber,
    FiberCable,
    HardwareSlots,
    SlotEmpty,
    InstallNim,
    RemoveNim,
    NimPowerOff,
    NimDisconnect,
    NimClearConfig,
    CableEffects,
    CableEffectsActive,
    CableDelay,
    CableLoss,
    CableLossSeed,
    CableRateCap,
    CableReset,
    TraceLinkLoss,
    TraceSpanningTreeBlocked,
    TraceAggregationBlocked,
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
    TraceAclDenied,
    TraceAclInbound,
    TraceAclOutbound,
    TraceAclRule,
    TraceAclImplicitDeny,
    TraceNoEchoReply,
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
    CanvasCopied,
    CanvasCut,
    CanvasDeleted,
    CanvasPasted,
    CanvasPasteCursor,
    CanvasClipboardFailed,
    Open,
    Save,
    SaveAs,
    New,
    Discard,
    Keep,
    Unsaved,
    UnsavedIdsOnly,
    Saved,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    SvgExported,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    SvgExportFailed,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    SvgExportExists,
    Opened,
    Migrated,
    OriginalProtected,
    Config,
    RunningEnabled,
    StartupEnabled,
    StartupDisabled,
    StartupSettings,
    StartupScope,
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
    AddHub,
    AddRepeater,
    Repeater,
    AddBridge,
    Bridge,
    Hub,
    HubFixedEthernet,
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
            PduSerialIpv4 => ("Serial · point-to-point", "Serial · точка-точка"),
            TraceSerialNextHop => (
                "Serial next hop does not match the peer IP",
                "IP следующего узла не совпадает с IP соседа на Serial",
            ),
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
                "Virtual commands only. No access to the host OS or the Internet.",
                "Только виртуальные команды. Без доступа к ОС хоста и Интернету.",
            ),
            TerminalHints => (
                "? Help   Tab Complete   Up/Down History   Ctrl+C Interrupt",
                "? Справка   Tab Дополнить   Вверх/вниз: история   Ctrl+C Прервать",
            ),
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
                "Enter a valid IPv4 address, optionally with a prefix (192.0.2.10/24).",
                "Введите корректный IPv4-адрес, при необходимости с префиксом (192.0.2.10/24).",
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
            EquipmentModels => ("Equipment models", "Модели оборудования"),
            AddGenericL3 => ("NetLab L3 switch", "L3-коммутатор NetLab"),
            AddGenericFiber => ("NetLab Fiber switch", "Коммутатор NetLab Fiber"),
            FiberCable => (
                "Fiber · 1 Gb/s full duplex",
                "Оптика · 1 Гбит/с, полный дуплекс",
            ),
            CustomChassis => ("Custom chassis", "Настраиваемое шасси"),
            CustomRouter => ("Router", "Маршрутизатор"),
            CustomSwitch => ("Switch", "Коммутатор"),
            CustomSerial => ("Serial ports", "Порты Serial"),
            CustomFiber => ("Fiber ports", "Оптические порты"),
            CustomInvalid => (
                "Add at least one data port.",
                "Добавьте хотя бы один порт передачи данных.",
            ),
            CustomAdd => ("Add device", "Добавить устройство"),
            CustomPowerOff => (
                "Power off the device to change its ports.",
                "Выключите устройство, чтобы изменить число портов.",
            ),
            CustomApply => ("Apply to chassis", "Применить к шасси"),
            CustomPortInUse => (
                "Disconnect the port and clear its running and startup settings first.",
                "Сначала отключите кабель и очистите текущие и сохранённые настройки порта.",
            ),
            GenericL3Hint => (
                "Eight copper gigabit ports. Supports IPv4 gateways for connected VLANs.",
                "Восемь медных гигабитных портов. Поддерживает IPv4-шлюзы подключённых VLAN.",
            ),
            HardwareSlots => ("Module slots", "Слоты модулей"),
            SlotEmpty => ("Empty", "Пусто"),
            InstallNim => ("Install NIM-2T", "Установить NIM-2T"),
            RemoveNim => ("Remove module", "Снять модуль"),
            NimPowerOff => (
                "Turn off this router to change modules.",
                "Выключите питание маршрутизатора, чтобы сменить модуль.",
            ),
            NimDisconnect => (
                "Disconnect the serial cables before removing this module.",
                "Перед снятием модуля отсоедините последовательные кабели.",
            ),
            NimClearConfig => (
                "Clear these ports in the running and startup configurations before removing the module.",
                "Перед снятием модуля очистите настройки его портов в текущей и стартовой конфигурациях.",
            ),
            CableEffects => ("Simulated impairments", "Имитация помех"),
            CableEffectsActive => ("Simulated impairments · active", "Имитация помех · вкл."),
            CableDelay => ("Delay, ms", "Задержка, мс"),
            CableLoss => ("Loss, ‰", "Потери, ‰"),
            CableLossSeed => ("Loss seed", "Зерно потерь"),
            CableRateCap => ("Rate limit, kb/s", "Лимит, кбит/с"),
            CableReset => ("Reset", "Сбросить"),
            TraceSpanningTreeBlocked => (
                "Port is not forwarding in spanning tree",
                "Порт не пересылает кадры по STP",
            ),
            TraceAggregationBlocked => (
                "Port is not forwarding in the bundle",
                "Порт не пересылает кадры в группе",
            ),
            TraceLinkLoss => ("Simulated cable loss", "Кадр потерян на кабеле"),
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
            TraceNatSource => ("source", "источник"),
            TraceNatDestination => ("destination", "назначение"),
            TraceNatUnavailable => (
                "No matching or available NAT translation",
                "Нет подходящей или свободной трансляции NAT",
            ),
            TraceDhcpUntrustedServerPort => (
                "DHCP reply on an untrusted switch port",
                "Ответ DHCP принят на недоверенном порту коммутатора",
            ),
            TraceDhcpArpBindingMismatch => (
                "ARP does not match a confirmed DHCP lease",
                "ARP не соответствует подтверждённой DHCP-аренде",
            ),
            TraceFirewallDenied => (
                "Zone firewall denied transit",
                "Межсетевой экран заблокировал передачу между зонами",
            ),
            TraceLearned => ("switch learned MAC", "коммутатор запомнил MAC"),
            TraceDropped => ("dropped", "отброшено"),
            TraceAclDenied => ("Blocked by ACL", "Заблокировано ACL"),
            TraceAclInbound => ("inbound", "входящий трафик"),
            TraceAclOutbound => ("outbound", "исходящий трафик"),
            TraceAclRule => ("rule", "правило"),
            TraceAclImplicitDeny => ("implicit deny", "запрет по умолчанию"),
            TraceNoEchoReply => ("No ICMP reply", "Нет ответа ICMP"),
            TraceDone => ("completed", "завершено"),
            TraceTruncated => ("Trace events omitted", "Событий не записано в трассу"),

            Workspace => ("Workspace", "Рабочая область"),
            Devices => ("Device catalog", "Каталог устройств"),
            AddServer => ("Add server", "Добавить сервер"),
            Server => ("Server", "Сервер"),
            File => ("File", "Файл"),
            CloseProject => ("Close project", "Закрыть проект"),
            Quit => ("Quit NetLab", "Выйти из NetLab"),
            Undo => ("Undo", "Отменить"),
            Redo => ("Redo", "Повторить"),
            CanvasCopied => (
                "Selected devices copied",
                "Выбранные устройства скопированы",
            ),
            CanvasCut => ("Selected devices cut", "Выбранные устройства вырезаны"),
            CanvasDeleted => ("Selected devices deleted", "Выбранные устройства удалены"),
            CanvasPasted => ("Schematic pasted", "Схема вставлена"),
            CanvasPasteCursor => (
                "Move the cursor over the workspace to paste",
                "Переместите курсор на рабочее поле для вставки",
            ),
            CanvasClipboardFailed => (
                "Schematic edit rejected; no changes made",
                "Изменение схемы отклонено; данные не изменены",
            ),
            Open => ("Open…", "Открыть…"),
            Save => ("Save", "Сохранить"),
            SaveAs => ("Save as…", "Сохранить как…"),
            New => ("New project", "Новый проект"),
            Discard => ("Discard changes", "Не сохранять изменения"),
            Keep => ("Keep editing", "Продолжить редактирование"),
            Unsaved => ("Unsaved changes", "Несохранённые изменения"),
            UnsavedIdsOnly => (
                "The diagram and settings match the saved file. Only internal ID counters changed.",
                "Схема и настройки совпадают с сохранённым файлом. Изменились только внутренние счётчики идентификаторов.",
            ),
            Saved => ("Project saved", "Проект сохранён"),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            SvgExported => ("Topology exported as SVG", "Схема экспортирована в SVG"),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            SvgExportFailed => (
                "SVG not saved. Choose a writable .svg destination.",
                "SVG не сохранён. Выберите доступное место и расширение .svg.",
            ),
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            SvgExportExists => (
                "File already exists. Choose a new name.",
                "Файл уже существует. Выберите другое имя.",
            ),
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
            StartupSettings => ("Startup configuration", "Стартовая конфигурация"),
            StartupScope => (
                "Applies to the whole device, not just its ports.",
                "Применяется ко всему устройству, а не только к портам.",
            ),
            SaveStartup => (
                "Save current configuration",
                "Сохранить текущую конфигурацию",
            ),
            RestoreStartup => (
                "Restore saved configuration",
                "Восстановить сохранённую конфигурацию",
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
            AddHub => ("Add hub", "Добавить концентратор"),
            Hub => ("Hub", "Концентратор"),
            AddRepeater => ("Add repeater", "Добавить повторитель"),
            Repeater => ("Repeater", "Повторитель"),
            AddBridge => ("Add bridge", "Добавить мост"),
            Bridge => ("Bridge", "Сетевой мост"),
            HubFixedEthernet => (
                "10 Mbps · Half duplex (fixed)",
                "10 Мбит/с · полудуплекс (фиксировано)",
            ),
            AddRouter => ("Add router", "Добавить маршрутизатор"),
            Inspector => ("Inspector", "Инспектор"),
            VlanTab => ("VLAN", "VLAN"),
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
            VtpCheck => ("Check VLAN exchange", "Проверить обмен VLAN"),
            VtpDirty => (
                "Apply or discard the draft before checking.",
                "Примените или сбросьте черновик перед проверкой.",
            ),
            VtpUnchecked => (
                "Exchange not checked for these settings.",
                "Обмен с этими настройками не проверен.",
            ),
            VtpChecking => (
                "Checking the virtual topology…",
                "Проверяется виртуальная топология…",
            ),
            VtpFailed => (
                "Could not check the virtual topology.",
                "Не удалось проверить виртуальную топологию.",
            ),
            VtpObservedOff => (
                "Exchange off; using local VLANs.",
                "Обмен выключен; используются локальные VLAN.",
            ),
            VtpNoServer => (
                "No reachable server; using local VLANs.",
                "Нет доступного сервера; используются локальные VLAN.",
            ),
            VtpOrigin => (
                "This switch shares its local VLANs.",
                "Этот коммутатор распространяет свои локальные VLAN.",
            ),
            VtpRelay => (
                "Relays exchange without replacing local VLANs. Source:",
                "Передаёт обмен, не заменяя локальные VLAN. Источник:",
            ),
            VtpLearns => ("VLANs received from", "VLAN получены от"),
            VtpConflict => (
                "Several servers are reachable; using local VLANs.",
                "Доступно несколько серверов; используются локальные VLAN.",
            ),
            VtpMore => ("More entries", "Дополнительных записей"),
            VtpTitle => ("VLAN distribution (VTP)", "Распространение VLAN (VTP)"),
            VtpLocal => ("Local VLAN directory", "Локальный список VLAN"),
            VtpDomain => ("Domain", "Домен"),
            VtpOff => ("Off", "Выключено"),
            VtpServer => ("Server", "Сервер"),
            VtpClient => ("Client", "Клиент"),
            VtpTransparent => ("Transparent relay", "Прозрачная передача"),
            VtpNoDomain => ("No domain", "Без домена"),
            VtpRunning => ("Running", "Текущая конфигурация"),
            VtpHint => (
                "Local settings only. Learned VLANs do not overwrite the local directory.",
                "Только локальные настройки. Полученные VLAN не меняют локальный список.",
            ),
            VtpInvalid => (
                "Use 1–32 ASCII letters, digits, hyphens or underscores; start with a letter or digit. Leave blank only in Off mode.",
                "Введите 1–32 латинские буквы, цифры, дефисы или подчёркивания. Первый символ — буква или цифра. Пустое поле допустимо только в выключенном режиме.",
            ),
            DtpTitle => ("Trunk negotiation", "Согласование транка"),
            DtpOff => ("Off", "Выключено"),
            DtpOffer => ("Offer static trunk", "Предлагать статический транк"),
            DtpAuto => ("Auto — wait for peer", "Auto — ждать соседа"),
            DtpDesirable => ("Desirable — initiate", "Desirable — инициировать"),
            DtpHint => (
                "Settings only. Negotiation depends on both ends of a direct copper link.",
                "Это настройки. Согласование зависит от обоих концов прямого медного соединения.",
            ),
            DtpFallback => ("Fallback access VLAN", "Резервная VLAN доступа"),
            DtpBlocked => (
                "Unavailable on an aggregated port or one with port security.",
                "Недоступно на порту в агрегате или с включённой защитой порта.",
            ),
            DtpCheck => ("Check negotiation", "Проверить согласование"),
            DtpUnchecked => ("Not checked", "Не проверено"),
            DtpChecking => (
                "Checking the virtual link…",
                "Проверка виртуального соединения…",
            ),
            DtpChecked => ("Negotiated with", "Согласовано с"),
            DtpNotSettled => ("No agreement observed", "Согласование не состоялось"),
            DtpCheckFailed => (
                "Could not check negotiation",
                "Не удалось проверить согласование",
            ),
            DtpApplyFirst => (
                "Apply or discard edits before checking.",
                "Сначала примените или сбросьте изменения.",
            ),
            DiscoveryTab => ("Discovery", "Соседи"),
            PortSecTab => ("Port security", "Защита портов"),
            SubifTab => ("VLAN gateways", "VLAN-шлюзы"),
            SubifHint => (
                "Use a trunk from the switch. Tagged ports on the router cannot also have an untagged IPv4 address.",
                "Подключите порт к trunk на коммутаторе. На порту роутера с VLAN-шлюзами нельзя задать IPv4 без тега.",
            ),
            SviHint => (
                "A gateway needs a configured VLAN and a forwarding port in that VLAN.",
                "Для работы шлюза создайте VLAN и подключите активный порт в этой VLAN.",
            ),
            SviEnable => ("Enable gateway", "Включить шлюз"),
            SviEnabled => ("Enabled", "Включён"),
            SviDisabled => ("Disabled", "Выключен"),
            SviUp => ("Operational", "Работает"),
            SviMissing => ("VLAN is not configured", "VLAN не настроена"),
            SviNoPort => ("No forwarding port", "Нет активного порта"),
            SviUnchecked => ("Status not checked", "Статус не проверен"),
            SviDuplicate => (
                "This VLAN already has a gateway.",
                "У этой VLAN уже есть шлюз.",
            ),
            SviConflict => (
                "Check for overlapping IPv4 subnets or the gateway limit.",
                "Проверьте пересечение IPv4-подсетей и лимит шлюзов.",
            ),
            SubifEmpty => ("No VLAN gateways configured.", "VLAN-шлюзы не настроены."),
            SubifAdd => ("Add gateway", "Добавить шлюз"),
            SubifEdit => ("Edit", "Изменить"),
            SubifRemove => ("Remove", "Удалить"),
            SubifCancel => ("Cancel edit", "Отменить правку"),
            SubifStage => ("Save to draft", "Сохранить в черновик"),
            SubifIp => ("Gateway address with prefix", "Адрес шлюза с префиксом"),
            SubifDraft => ("Unapplied changes", "Изменения не применены"),
            SubifInvalidVlan => (
                "Enter a VLAN from 1 to 4094.",
                "Введите номер VLAN от 1 до 4094.",
            ),
            SubifInvalidIp => (
                "Enter a valid host IPv4 address, optionally with a prefix (192.0.2.1/24).",
                "Введите корректный IPv4-адрес узла, при необходимости с префиксом (192.0.2.1/24).",
            ),
            SubifDuplicate => (
                "This port already has that VLAN.",
                "Этот VLAN уже настроен на порту.",
            ),
            SubifConflict => (
                "Networks overlap, or this port has an untagged IPv4 address.",
                "Подсети пересекаются или на порту задан IPv4 без тега.",
            ),
            PortSecOnlyAccess => (
                "Available on standalone copper access ports.",
                "Только для отдельных медных портов доступа.",
            ),
            PortSecStale => (
                "Settings changed elsewhere. Discard this draft to refresh.",
                "Настройки изменились. Сбросьте черновик, чтобы их обновить.",
            ),
            PortSecOff => (
                "Turn on the switch to edit settings.",
                "Включите коммутатор для редактирования.",
            ),
            PortSecNoPort => (
                "No eligible access ports.",
                "Нет подходящих портов доступа.",
            ),
            PortSecEnable => ("Enable port security", "Включить защиту порта"),
            PortSecMaximum => ("Maximum MAC addresses", "Лимит MAC-адресов"),
            PortSecProtect => ("Protect · drop silently", "Protect · тихо отбросить"),
            PortSecRestrict => ("Restrict · drop and count", "Restrict · отбросить и учесть"),
            PortSecShutdown => (
                "Shutdown · disable in probe",
                "Shutdown · отключить в прогоне",
            ),
            PortSecFixed => ("Fixed MAC addresses", "Статические MAC-адреса"),
            PortSecRemove => ("Remove", "Убрать"),
            PortSecAdd => ("Add address", "Добавить адрес"),
            PortSecInvalid => (
                "Enter a unique individual MAC as hhhh.hhhh.hhhh.",
                "Введите уникальный индивидуальный MAC в формате hhhh.hhhh.hhhh.",
            ),
            PortSecApply => ("Apply", "Применить"),
            PortSecFailed => (
                "Settings are no longer valid for this port.",
                "Настройки больше не подходят этому порту.",
            ),
            PortSecProbe => (
                "Observations from the current PDU probe",
                "Наблюдения из текущей проверки PDU",
            ),
            PortSecViolations => ("Violations", "Нарушения"),
            PortSecDisabled => ("Disabled by port security", "Отключён защитой порта"),
            PortSecRecover => ("Recover port", "Восстановить порт"),
            PortSecRecovered => (
                "Port recovered for the next PDU.",
                "Порт восстановлен для следующей проверки PDU.",
            ),
            PortSecLearned => ("Learned MAC addresses", "Изученные MAC-адреса"),
            PortSecUnobserved => (
                "No runtime record for this port in this probe.",
                "В этом прогоне нет записи о состоянии порта.",
            ),
            PortSecNoProbe => (
                "Run a PDU on the current topology to see observations.",
                "Запустите PDU на текущей схеме, чтобы увидеть наблюдения.",
            ),
            DiscoveryOn => ("on", "вкл."),
            DiscoveryOff => ("off", "выкл."),
            DiscoveryCdp => ("Enable CDP", "Включить CDP"),
            DiscoveryLldp => ("Enable LLDP", "Включить LLDP"),
            DiscoveryDeviceOff => (
                "Power on the device to change its settings.",
                "Включите устройство, чтобы изменить настройки.",
            ),
            DiscoveryOverrides => (
                "Port settings are remembered when a protocol is disabled globally.",
                "Настройки портов сохраняются, даже если протокол выключен на устройстве.",
            ),
            DiscoveryCdpPort => ("CDP on this port", "CDP на порту"),
            DiscoveryLldpSend => ("LLDP transmit", "Передача LLDP"),
            DiscoveryLldpReceive => ("LLDP receive", "Приём LLDP"),
            DiscoveryPreview => ("Direct neighbors", "Прямые соседи"),
            DiscoveryHint => (
                "Checks the applied settings separately from the main simulation. It advances 15 virtual seconds.",
                "Отдельная проверка применённых настроек за 15 виртуальных секунд.",
            ),
            DiscoveryCheck => ("Check neighbors", "Проверить соседей"),
            DiscoveryBusy => (
                "Checking virtual links…",
                "Проверяем виртуальные соединения…",
            ),
            DiscoveryFailed => (
                "Could not check the virtual neighbors.",
                "Не удалось проверить виртуальных соседей.",
            ),
            DiscoveryNone => (
                "No announcements received. Check the cable and both devices’ protocol settings.",
                "Объявления не получены. Проверьте кабель и настройки протокола на обоих устройствах.",
            ),
            DiscoveryEnableFirst => (
                "Power on the device and apply CDP or LLDP settings to check neighbors.",
                "Включите устройство и примените настройки CDP или LLDP, чтобы проверить соседей.",
            ),
            DiscoveryTtl => ("Expires in, s", "Истечёт через, с"),
            AggTab => ("EtherChannel", "EtherChannel"),
            AggStatic => ("Static · on", "Вручную · on"),
            AggPreview => ("Negotiation preview", "Проверка согласования"),
            AggPreviewHint => (
                "Uses applied settings in a separate simulation. A negotiated link may still be blocked by STP.",
                "Отдельная симуляция по применённым настройкам. Согласованный канал всё равно может блокироваться STP.",
            ),
            AggAdvance => ("Advance to seconds:", "Перейти к секунде:"),
            AggFailed => (
                "Could not run the negotiation preview.",
                "Не удалось проверить согласование.",
            ),
            AggActive => ("Negotiated", "Согласовано"),
            AggPending => ("Waiting for negotiation", "Ожидает согласования"),
            AggNoLink => ("No cable", "Нет кабеля"),
            AggDown => ("Link down", "Соединение неактивно"),
            AggPeerUngrouped => (
                "Other port is not a group member",
                "Ответный порт не входит в группу",
            ),
            AggSplitPartners => (
                "Links lead to different groups",
                "Кабели ведут к разным группам",
            ),
            AggModeMismatch => ("Incompatible modes", "Несовместимые режимы"),
            AggNoInitiator => (
                "Neither end starts negotiation",
                "Ни одна сторона не начинает согласование",
            ),
            AggHalfDuplex => ("Full duplex required", "Нужен полнодуплексный режим"),
            AggVlanMismatch => ("VLAN settings differ", "Настройки VLAN различаются"),
            AggLinkMismatch => (
                "Port speed or MTU differs",
                "Отличается скорость порта или MTU",
            ),
            AggUnavailableStatus => ("No negotiation result", "Нет результата согласования"),
            AggInfo => (
                "Edit the group, then apply changes to include them in the preview.",
                "Примените изменения группы, чтобы учесть их в проверке согласования.",
            ),
            AggStartup => (
                "Groups in startup configuration",
                "Групп в стартовой конфигурации",
            ),
            AggStale => (
                "Configuration changed outside this tab. Discard this draft to load the latest settings.",
                "Конфигурация изменилась вне этой вкладки. Сбросьте черновик, чтобы загрузить её.",
            ),
            AggGroup => ("Group", "Группа"),
            AggMembers => ("Member ports", "Порты группы"),
            AggRemove => ("Remove", "Убрать"),
            AggUnavailable => ("No unused ports", "Нет свободных портов"),
            AggAdd => ("Add port", "Добавить порт"),
            AggDelete => ("Delete group", "Удалить группу"),
            AggDiscard => ("Discard draft", "Сбросить черновик"),
            TreeTab => ("Spanning Tree", "Связующее дерево"),
            TreeMode => ("Mode", "Режим"),
            TreeDisabled => ("Disabled", "Выключено"),
            TreePriority => ("Bridge priority", "Приоритет коммутатора"),
            TreePathCost => ("Path cost", "Стоимость пути"),
            TreeAutoCost => ("Automatic cost", "Автоматическая стоимость"),
            TreeRunning => ("Running settings", "Текущие настройки"),
            TreeStartup => ("Startup settings", "Стартовые настройки"),
            TreeDraftReplaced => (
                "Running settings changed. The previous draft was discarded.",
                "Текущие настройки изменились. Прежний черновик сброшен.",
            ),
            TreePoweredOff => (
                "Switch is off. Power it on to edit running settings.",
                "Коммутатор выключен. Включите его, чтобы менять настройки.",
            ),
            TreePreview => ("Tree diagnostics", "Диагностика дерева"),
            TreePreviewHint => (
                "Separate virtual run from the applied settings. It does not advance traffic on the workspace.",
                "Отдельный прогон по применённым настройкам. Он не двигает симуляцию трафика в проекте.",
            ),
            TreeStart => ("Start from zero", "Запустить с нуля"),
            TreeStep => ("Advance 2 seconds", "Продвинуть на 2 секунды"),
            TreeBusy => (
                "Advancing virtual time…",
                "Идёт прогон виртуального времени…",
            ),
            TreePreviewError => (
                "The tree preview could not advance.",
                "Не удалось выполнить прогон дерева.",
            ),
            TreePreviewPartial => (
                "Event limit reached. The view shows the time that was reached.",
                "Достигнут лимит событий. Показано состояние на достигнутый момент.",
            ),
            TreeRoot => ("Root bridge", "Корневой коммутатор"),
            TreeRole => ("Role", "Роль"),
            TreePhase => ("State", "Состояние"),
            TreeNotParticipating => ("Inactive", "Не участвует"),
            TreeTime => ("Virtual time, s", "Виртуальное время, с"),
            TreeRoleRoot => ("Root", "Корневой"),
            TreeRoleEdge => ("Edge", "Краевой"),
            TreeRoleDesignated => ("Designated", "Назначенный"),
            TreeRoleAlternate => ("Alternate", "Резервный"),
            TreeRoleUnmanaged => ("Unmanaged peer", "Сосед вне дерева"),
            TreeDiscarding => ("Discarding", "Блокировка"),
            TreeListening => ("Listening", "Прослушивание"),
            TreeLearning => ("Learning", "Обучение"),
            TreeForwarding => ("Forwarding", "Передача"),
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
    Hub,
    Repeater,
    Bridge,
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
            Self::Hub => Text::Hub,
            Self::Repeater => Text::Repeater,
            Self::Bridge => Text::Bridge,
            Self::Router => Text::Router,
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Server => Color32::from_rgb(206, 153, 241),
            Self::Pc => Color32::from_rgb(63, 206, 178),
            Self::Switch => Color32::from_rgb(240, 171, 87),
            Self::Hub | Self::Repeater => Color32::from_rgb(173, 186, 128),
            Self::Bridge => Color32::from_rgb(197, 149, 111),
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
            Profile::Hub => Kind::Hub,
            Profile::Repeater => Kind::Repeater,
            Profile::Bridge => Kind::Bridge,
        }
    }
}
impl Kind {
    fn profile(self) -> Profile {
        match self {
            Self::Pc => Profile::Computer,
            Self::Server => Profile::Server,
            Self::Switch => Profile::Switch,
            Self::Hub => Profile::Hub,
            Self::Repeater => Profile::Repeater,
            Self::Bridge => Profile::Bridge,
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
    clean_checkpoint: Option<Project>,
    clean_leases: netlab_topology::lease_hints::LeaseHints,
    revision: u64,
    dhcp: Option<(u64, netlab_packet_core::DhcpSession<'static>)>,
    rip: Option<netlab_packet_core::rip::Session>,
    rip_clock: rip_ui::AutoClock,
    ripng: ripng_ui::Runtime,
    ospf: ospf_ui::Runtime,
    eigrp: eigrp_ui::Runtime,
    hsrp: hsrp_ui::Runtime,
    ipv6_host: ipv6_host::Runtime,
    dhcpv6_leases: dhcpv6_lease_ui::Runtime,
    syslog: netlab_packet_core::syslog::Journal,
    mail: netlab_packet_core::mail_lab::Runtime,
    aaa: aaa_client_ui::Store,
    remote_console: remote_console_ui::Runtime,
    service_versions: services::ServiceVersions,
    voice: Option<netlab_packet_core::voip::Directory>,
    phone_boot: phone_boot::Runtime,
    wireless: netlab_packet_core::wireless::Associations,
    wan: wan::Runtime,
    transaction: u32,
    undo: VecDeque<Project>,
    redo: VecDeque<Project>,
    // The local GUI and device CLI tab share authentic console sessions.
    local_console: netlab_device_cli::console::Book,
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
            clean_checkpoint: Some(Project::default()),
            clean_leases: Default::default(),
            revision: 0,
            dhcp: None,
            rip: None,
            rip_clock: Default::default(),
            ripng: ripng_ui::Runtime::default(),
            ospf: ospf_ui::Runtime::default(),
            eigrp: eigrp_ui::Runtime::default(),
            hsrp: hsrp_ui::Runtime::default(),
            ipv6_host: ipv6_host::Runtime::default(),
            dhcpv6_leases: dhcpv6_lease_ui::Runtime::default(),
            syslog: Default::default(),
            mail: Default::default(),
            aaa: Default::default(),
            remote_console: Default::default(),
            service_versions: Default::default(),
            voice: None,
            phone_boot: Default::default(),
            wireless: Default::default(),
            wan: Default::default(),
            transaction: 0,
            undo: VecDeque::new(),
            redo: VecDeque::new(),
            local_console: Default::default(),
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
        ws.mark_saved();
        Some(ws)
    }
    fn with_opened(opened: netlab_project_format::Opened) -> Option<Self> {
        let mut workspace = Self::with_topology(opened.project)?;
        workspace.restore_lease_hints(opened.lease_hints.as_ref());
        workspace.mark_saved();
        Some(workspace)
    }
    fn update_lease_dirty(&mut self) {
        if self.clean_leases != self.lease_hints() {
            self.dirty = true;
        } else if let Some(clean) = &self.clean_checkpoint {
            self.dirty = clean != &self.topology;
        }
    }

    fn mark_saved(&mut self) {
        self.clean_checkpoint = Some(self.topology.clone());
        self.clean_leases = self.lease_hints();
        self.dirty = false;
    }
    fn has_only_unsaved_id_counters(&self) -> bool {
        self.dirty
            && self.clean_leases == self.lease_hints()
            && self.clean_checkpoint.as_ref().is_some_and(|saved| {
                saved != &self.topology && saved.same_content_except_id_counters(&self.topology)
            })
    }

    fn detach_checkpoint(&mut self, dirty: bool) {
        self.clean_checkpoint = None;
        self.dirty = dirty;
    }
    #[cfg(test)]
    fn add(&mut self, kind: Kind) -> bool {
        self.add_equipment(kind, None, None, None)
    }
    #[cfg(test)]
    fn add_model(&mut self, model: EquipmentModel) -> bool {
        self.add_equipment(Kind::from(model.profile()), Some(model), None, None)
    }
    #[cfg(test)]
    fn add_custom(&mut self, profile: Profile, layout: CustomLayout) -> bool {
        layout.valid_for(profile)
            && self.add_equipment(Kind::from(profile), None, Some(layout), None)
    }
    fn add_equipment(
        &mut self,
        kind: Kind,
        model: Option<EquipmentModel>,
        layout: Option<CustomLayout>,
        placement: Option<Position>,
    ) -> bool {
        let previous = self.topology.clone();
        let i = self.topology.nodes().count() as i32;
        let Ok(Applied::Device(runtime)) = self.engine.apply(Command::AddDevice) else {
            return false;
        };
        let name = format!(
            "{} {:02}",
            model.map_or(kind_token(kind), EquipmentModel::name),
            runtime.get()
        );
        let position = placement.unwrap_or(Position {
            x: 16 + (i % 3) * 142,
            y: 16 + (i / 3) * 85,
        });
        let command = match (model, layout) {
            (Some(model), _) => Change::AddModel {
                model,
                name,
                position,
            },
            (None, Some(layout)) => Change::AddCustom {
                profile: kind.profile(),
                layout,
                name,
                position,
            },
            (None, None) => Change::Add {
                profile: kind.profile(),
                name,
                position,
            },
        };
        let Ok(Edit::NodeAdded(id)) = self.topology.apply(command) else {
            let _ = self.engine.apply(Command::RemoveDevice(runtime));
            return false;
        };
        if model == Some(EquipmentModel::IpPhone) {
            let _ = self.topology.set_running_dhcp_client(id, true);
        }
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

    fn has_bridged_radio(&self) -> bool {
        self.topology.nodes().any(|(id, _)| {
            self.topology.wireless_client_available(id)
                && self
                    .wireless
                    .access_point(&self.topology, id)
                    .and_then(|ap| self.topology.node(ap))
                    .is_some_and(|ap| ap.model == Some(EquipmentModel::WirelessAccessPoint))
        })
    }

    fn start_pdu_ipv4(
        &self,
        source: NodeId,
        destination: std::net::Ipv4Addr,
    ) -> Result<netlab_packet_core::EchoSession, netlab_packet_core::Error> {
        // For associated Wi-Fi, include the disposable bridged radio segment
        // even when static IPv4 means there is no DHCP runtime at all.
        if self.has_bridged_radio() {
            return netlab_packet_core::start_project_echo(
                &self.service_project(),
                source,
                destination,
            );
        }
        let dhcp = self
            .dhcp
            .as_ref()
            .filter(|(revision, _)| *revision == self.revision)
            .map(|(_, runtime)| runtime);
        if let Some(runtime) = &self.rip {
            runtime.start_echo(source, destination, dhcp)
        } else if let Some(runtime) = dhcp {
            runtime.start_echo(
                Endpoint {
                    node: source,
                    port: 0,
                },
                destination,
            )
        } else {
            netlab_packet_core::start_project_echo(&self.topology, source, destination)
        }
    }

    fn record(&mut self, previous: Project) {
        self.record_history(previous);
    }

    fn editor_only_change(previous: &Project, current: &Project) -> bool {
        previous != current && previous.same_network_configuration(current)
    }

    fn record_history(&mut self, previous: Project) {
        if Self::editor_only_change(&previous, &self.topology) {
            remember(&mut self.undo, previous);
            self.redo.clear();
            self.dirty = true;
            return;
        }
        let service_only =
            previous != self.topology && previous.same_except_application_services(&self.topology);
        self.reconcile_service_versions(&previous, service_only);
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
        self.wan.revoke();
        self.refresh_dhcp_runtime();
        if !service_only {
            self.ripng.invalidate();
            self.ospf.invalidate();
            self.eigrp.invalidate();
            self.hsrp.invalidate();
            self.ipv6_host.invalidate();
            self.dhcpv6_leases.invalidate();
        }
        self.mail.reconcile(&self.topology);
        self.aaa.reconcile(&self.topology);
        if let Some(voice) = &mut self.voice {
            voice.replace_project(&self.topology);
        }
        self.wireless.reconcile(&self.topology);
    }
    fn change(&mut self, command: Change) -> bool {
        let previous = self.topology.clone();
        if self.topology.apply(command).is_err() {
            return false;
        }
        self.record_if_changed(previous);
        true
    }
    fn set_nim_module(
        &mut self,
        node: NodeId,
        slot: NimSlot,
        module: Option<NimModule>,
    ) -> Result<(), netlab_topology::Error> {
        let previous = self.topology.clone();
        self.topology.set_nim_module(node, slot, module)?;
        self.record_if_changed(previous);
        Ok(())
    }

    fn resize_equipment(
        &mut self,
        node: NodeId,
        layout: CustomLayout,
    ) -> Result<(), netlab_topology::Error> {
        let previous = self.topology.clone();
        self.topology.set_custom_layout(node, layout)?;
        self.record_if_changed(previous);
        Ok(())
    }

    fn gui_console(&mut self) -> netlab_device_cli::console::Target<'_> {
        self.local_console.target(&mut self.topology)
    }
    fn console_draft(&self) -> netlab_device_cli::console::Draft {
        self.local_console.draft(&self.topology)
    }
    fn commit_console_draft(&mut self, draft: netlab_device_cli::console::Draft) {
        (self.topology, self.local_console) = draft.finish();
    }
    fn record_if_changed(&mut self, previous: Project) {
        if self.topology != previous {
            for (node, _) in previous.nodes() {
                if previous.powered(node) != self.topology.powered(node) {
                    self.local_console.invalidate(node);
                }
            }
            self.record(previous);
        }
    }
    fn record_cli_change(&mut self, previous: Project) {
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
        self.local_console.clear();
        let editor_only = Self::editor_only_change(&previous, &self.topology);
        let service_only =
            previous != self.topology && previous.same_except_application_services(&self.topology);
        self.reconcile_service_versions(&previous, service_only);
        remember(if redo { &mut self.undo } else { &mut self.redo }, previous);
        self.engine = engine;
        self.runtime = runtime;
        if editor_only {
            self.dirty = self.clean_checkpoint.as_ref() != Some(&self.topology)
                || self.clean_leases != self.lease_hints();
            return true;
        }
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
        // Keep allocator high-water marks: returning to the same visible
        // graph is not enough if any persisted state still differs.
        self.dirty = self.clean_checkpoint.as_ref() != Some(&self.topology);
        self.revision = self.revision.wrapping_add(1);
        self.wan.revoke();
        self.refresh_dhcp_runtime();
        if !service_only {
            self.ripng.invalidate();
            self.ospf.invalidate();
            self.eigrp.invalidate();
            self.hsrp.invalidate();
            self.ipv6_host.invalidate();
            self.dhcpv6_leases.invalidate();
        }
        self.mail.reconcile(&self.topology);
        self.aaa.reconcile(&self.topology);
        if let Some(voice) = &mut self.voice {
            voice.replace_project(&self.topology);
        }
        self.wireless.reconcile(&self.topology);
        self.update_lease_dirty();
        true
    }
    fn remove(&mut self, id: NodeId) {
        if self.change(Change::Remove(id)) {
            self.syslog.clear(id);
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
        Kind::Hub => "Hub",
        Kind::Repeater => "Repeater",
        Kind::Bridge => "Bridge",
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
        let axis = |origin: i32, pixels: f32| origin.saturating_add(pixels.round() as i32);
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
    initialized: bool,
    remote: Option<(
        NodeId,
        netlab_packet_core::management::Target,
        netlab_topology::management::Protocol,
    )>,
    session: netlab_device_cli::Session,
    input: String,
    transcript: VecDeque<String>,
    editor: terminal_ui::LineEditor,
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

    fn local_prompt_ui(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
        probe: Option<&netlab_packet_core::EchoSession>,
    ) {
        if workspace.topology.powered(id) != Some(true) {
            workspace.local_console.invalidate(id);
            self.prompt_ui(ui, workspace, id, locale, probe);
            return;
        }
        self.session = workspace.local_console.session(&workspace.topology, id);
        self.initialized = true;
        for event in workspace.local_console.drain(id) {
            if let Some(command) = event.remember {
                self.editor.remember(&command);
            }
            self.append(format!("{} {}", event.prompt, event.display));
            match event.result {
                Ok(output) => {
                    for line in output.lines() {
                        self.append(line.into());
                    }
                }
                Err(error) => self.append(terminal_error(error, locale)),
            }
        }
        self.prompt_ui(ui, workspace, id, locale, probe);
        workspace
            .local_console
            .update_session(&workspace.topology, id, self.session.clone());
    }

    fn prompt_ui(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
        probe: Option<&netlab_packet_core::EchoSession>,
    ) {
        if workspace.topology.powered(id) != Some(true) {
            self.initialized = false;
            self.input.clear();
            self.transcript.clear();
            ui.label("Device powered off");
            return;
        }
        if !self.initialized {
            self.session = netlab_device_cli::Session::console(&workspace.topology, id);
            self.initialized = true;
        }
        let salt = ("device-terminal", id.get());
        let prompt = self
            .session
            .prompt(&workspace.topology, id)
            .unwrap_or_default();
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("CLI").strong())
                .on_hover_text(locale.get(Text::TerminalOffline));
            ui.weak(locale.get(Text::TerminalHints));
            ui.weak("netlab help");
        });
        ui.add_space(3.0);
        let action = self.editor.show(
            ui,
            salt,
            &prompt,
            &mut self.input,
            &self.transcript,
            netlab_device_cli::settings::MAX_COMMAND_BYTES + 1,
            true,
        );
        use terminal_ui::Action;
        let command = match action {
            Action::Submit(line)
                if line.trim().is_empty() && !self.session.authentication_pending() =>
            {
                self.append(prompt.clone());
                None
            }
            Action::Submit(line) => Some(line),
            Action::Interrupt => {
                let input = std::mem::take(&mut self.input);
                self.append(format!(
                    "{prompt} {}^C",
                    if self.session.secret_input() {
                        "[redacted]".into()
                    } else {
                        netlab_device_cli::redact_command(&input)
                    }
                ));
                None
            }
            Action::Clear => {
                self.transcript.clear();
                None
            }
            Action::EndConfig if prompt.contains("(config") => {
                self.input.clear();
                Some("end".into())
            }
            Action::Complete => {
                if let Some(line) = self.session.complete(&workspace.topology, id, &self.input) {
                    self.input = line;
                } else {
                    self.suggest(workspace, id, locale);
                }
                self.editor.cursor_to_end(ui, salt, &self.input);
                None
            }
            Action::Help => {
                self.suggest(workspace, id, locale);
                self.editor.cursor_to_end(ui, salt, &self.input);
                None
            }
            Action::PasteRejected => {
                self.append(
                    services::label(
                        locale,
                        "Paste exceeds terminal limits.",
                        "Вставленный текст превышает лимит терминала.",
                    )
                    .into(),
                );
                None
            }
            _ => None,
        };
        if let Some(line) = command {
            // A multiline paste can leave an unfinished last line in the editor.
            let draft = std::mem::replace(&mut self.input, line);
            let current = probe.filter(|p| p.matches_project(&workspace.topology));
            let sessions: Vec<_> = current
                .into_iter()
                .flat_map(|p| p.inspection_sessions())
                .filter(|s| s.ingress.node == id)
                .collect();
            let security = current.map(|p| netlab_device_cli::SecurityView {
                acl_hits: p.view().acl_hits,
                sessions: &sessions,
            });
            self.execute_with_observation(
                workspace,
                id,
                locale,
                security,
                current.map(|p| p.view().trace),
            );
            self.input = draft;
            self.editor.cursor_to_end(ui, salt, &self.input);
        }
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
                        let result =
                            if netlab_device_cli::export_config(&workspace.topology, id, false)
                                .ok()
                                .as_deref()
                                != Some(plan.before())
                            {
                                Err(netlab_device_cli::ConfigError::StalePreview)
                            } else {
                                workspace
                                    .gui_console()
                                    .submit(
                                        id,
                                        netlab_device_cli::settings::Setting::Import(
                                            plan.after().to_owned(),
                                        ),
                                    )
                                    .map_err(|_| {
                                        netlab_device_cli::ConfigError::Device(
                                            netlab_device_cli::ErrorKind::ConfigurationRejected,
                                        )
                                    })
                            };
                        match result {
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

    #[cfg(test)]
    fn execute(
        &mut self,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
        security: Option<netlab_device_cli::SecurityView<'_>>,
    ) {
        self.execute_with_observation(workspace, id, locale, security, None);
    }

    fn execute_with_observation(
        &mut self,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
        security: Option<netlab_device_cli::SecurityView<'_>>,
        packet_trace: Option<&[netlab_packet_core::Entry]>,
    ) {
        if self.input.trim().is_empty() && !self.session.authentication_pending() {
            self.input.clear();
            return;
        }
        let line = std::mem::take(&mut self.input);
        let display = if self.session.secret_input() {
            "[redacted]".into()
        } else {
            netlab_device_cli::redact_command(&line)
        };
        if !self.session.authentication_pending() && line == display {
            self.editor.remember(&line);
        }
        if let Some((pc, target, protocol)) = self.remote {
            let snapshot = workspace.service_project();
            match netlab_packet_core::management::exchange(&snapshot, pc, target, protocol) {
                Ok(report)
                    if matches!(
                        report.outcome,
                        netlab_packet_core::tcp::Outcome::Received(_)
                    ) => {}
                _ => {
                    self.append("Connection lost; command not executed.".into());
                    return;
                }
            }
        }
        let prompt = self
            .session
            .prompt(&workspace.topology, id)
            .unwrap_or_default();
        self.append(format!("{prompt} {display}"));
        let previous = workspace.topology.clone();
        let bindings: Vec<_> = workspace
            .dhcp
            .as_ref()
            .filter(|(revision, _)| *revision == workspace.revision)
            .into_iter()
            .flat_map(|(_, runtime)| runtime.bindings_for(id))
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
        use netlab_device_cli::{RipngView, RuntimeView};
        let ripng = if workspace.ripng.is_advancing(workspace.revision) {
            RipngView::Advancing
        } else {
            workspace
                .ripng
                .session()
                .map_or(RipngView::Idle, RipngView::Ready)
        };
        let diagnostic_snapshot = workspace.leased_project();
        match self.session.execute_with_view(
            &mut workspace.topology,
            id,
            &line,
            RuntimeView {
                bindings: Some(&bindings),
                rip: rip_rows.as_deref(),
                ripng,
                security,
                ospfv2: workspace
                    .ospf
                    .view(netlab_topology::ospf::Version::V2, workspace.revision),
                ospfv3: workspace
                    .ospf
                    .view(netlab_topology::ospf::Version::V3, workspace.revision),
                eigrp: workspace.eigrp.view(workspace.revision),
                packet_trace,
                diagnostics_project: Some(&diagnostic_snapshot),
                diagnostics_rip: workspace.rip.as_ref(),
            },
        ) {
            Ok(reply) => {
                workspace.record_cli_change(previous);
                for line in reply.output.lines() {
                    self.append(line.into());
                }
            }
            Err(error) => {
                let message = terminal_error(error, locale);
                self.append(message);
            }
        }
    }
}

fn terminal_error(error: netlab_device_cli::Error, locale: Locale) -> String {
    match (error.kind, locale) {
        (netlab_device_cli::ErrorKind::InvalidDhcpReservation, Locale::Ru) => format!(
            "Неверный резерв DHCP: проверьте доступность IPv4 и MAC в формате hhhh.hhhh.hhhh; столбец {}",
            error.column
        ),
        (netlab_device_cli::ErrorKind::InvalidDhcpReservation, _) => format!(
            "Invalid DHCP reservation: check the available IPv4 and hhhh.hhhh.hhhh MAC; column {}",
            error.column
        ),
        (_, Locale::Ru) => format!("Ошибка {:?}, столбец {}", error.kind, error.column),
        _ => format!("Error {:?}, column {}", error.kind, error.column),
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
                let response = ui.add(edit);
                if response.changed() {
                    self.invalid = false;
                }
                if response.lost_focus()
                    && matches!(
                        label,
                        Text::HostAddress | Text::InterfaceAddress | Text::SubifIp
                    )
                {
                    autofill_ipv4_prefix(&mut self.input);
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

/// Device tabs are document-local UI state, not persistent egui state indexed
/// only by NodeId: different CNL files routinely reuse node numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DevicePage {
    profile: Profile,
    model: Option<EquipmentModel>,
    mode: u8,
}

impl DevicePage {
    fn new(profile: Profile, model: Option<EquipmentModel>) -> Self {
        let mode = if model == Some(EquipmentModel::IpPhone) {
            0
        } else if profile == Profile::Router
            || matches!(
                model,
                Some(EquipmentModel::InternetCloud | EquipmentModel::WirelessAccessPoint)
            )
        {
            2
        } else if matches!(
            profile,
            Profile::Computer | Profile::Server | Profile::Switch
        ) {
            1
        } else {
            0
        };
        Self {
            profile,
            model,
            mode,
        }
    }

    fn valid_mode(self) -> bool {
        match self.mode {
            0 => true,
            1 | 2 => {
                (self.mode == 2 && self.model == Some(EquipmentModel::WirelessAccessPoint))
                    || self.model != Some(EquipmentModel::IpPhone)
                        && matches!(
                            self.profile,
                            Profile::Computer | Profile::Server | Profile::Switch | Profile::Router
                        )
            }
            3 => self.profile == Profile::Router,
            4 => !matches!(self.profile, Profile::Router | Profile::Switch),
            5 => matches!(self.profile, Profile::Router | Profile::Switch),
            _ => false,
        }
    }

    fn reconcile(&mut self, profile: Profile, model: Option<EquipmentModel>) {
        if self.profile != profile || self.model != model || !self.valid_mode() {
            *self = Self::new(profile, model);
        }
    }
}

struct Desktop {
    brand: egui::TextureHandle,
    workspace: Workspace,
    locale: Locale,
    backend: String,
    dark: bool,
    inspector_left: bool,
    inspector_visible: bool,
    device_windows: std::collections::BTreeSet<NodeId>,
    device_pages: BTreeMap<NodeId, DevicePage>,
    focus_device_window: Option<NodeId>,
    terminals: BTreeMap<NodeId, DeviceTerminal>,
    voip_editors: BTreeMap<NodeId, voip_ui::Editor>,
    router_configs: BTreeMap<NodeId, router_config_ui::Editor>,
    management_editors: BTreeMap<NodeId, management_ui::Editor>,
    vlan_drafts: BTreeMap<NodeId, vlan::Draft>,
    discovery_drafts: BTreeMap<NodeId, discovery_ui::Draft>,
    port_security_drafts: BTreeMap<NodeId, port_security_ui::Draft>,
    dhcp_snooping_drafts: BTreeMap<NodeId, dhcp_snooping_ui::Draft>,
    subinterface_drafts: BTreeMap<NodeId, subinterface_ui::Draft>,
    wireless_editors: BTreeMap<NodeId, wireless_ui::Editor>,
    svi_drafts: BTreeMap<NodeId, svi_ui::Draft>,
    discovery_monitor: discovery_ui::Monitor,
    aggregation_drafts: BTreeMap<NodeId, aggregation_ui::Draft>,
    tree_drafts: BTreeMap<NodeId, spanning_tree_ui::Draft>,
    aggregation_monitor: aggregation_monitor::Monitor,
    tree_monitor: spanning_tree_ui::Monitor,
    computers: BTreeMap<NodeId, pc::ComputerDesktop>,
    servers: BTreeMap<NodeId, services::ServerDesktop>,
    hostname_drafts: BTreeMap<NodeId, ConfigDraft>,
    interface_drafts: BTreeMap<Endpoint, ConfigDraft>,
    pending_port: Option<Endpoint>,
    cable_tool: canvas_ui::CableTool,
    placement_tool: Option<canvas_ui::Placement>,
    repeat_tool: bool,
    shift_click: canvas_ui::ShiftClick,
    custom_catalog: equipment_ui::Catalog,
    custom_resize: equipment_ui::Resize,
    selected_cable: Option<LinkId>,
    cable_effects_draft: Option<(LinkId, u64, LinkEffects)>,
    rename: Option<(NodeId, String)>,
    lab_open: bool,
    ping_mode: PingMode,
    pdu_source: Option<NodeId>,
    pdu_target: Option<NodeId>,
    pdu_event: Option<usize>,
    pdu_filter: EventFilter,
    pdu_session: Option<netlab_packet_core::EchoSession>,
    pdu_completed: Option<netlab_packet_core::EchoSession>,
    pdu_revision: u64,
    pdu_wireless_revision: u64,
    pdu_playback: Option<pdu_playback::Run>,
    pdu_speed: pdu_playback::Speed,
    serial_result: Option<SerialResult>,
    ipv4_edit: Option<(NodeId, ConfigDraft, ConfigDraft)>,
    route_draft: route_ui::Draft,
    nat_draft: nat_ui::Draft,
    firewall_draft: firewall_ui::Draft,
    ipv6_router_draft: ipv6_ui::Draft,
    rip_draft: rip_ui::Draft,
    ospf_draft: ospf_ui::Draft,
    eigrp_draft: eigrp_ui::Draft,
    hsrp_draft: hsrp_ui::Draft,
    dhcp_relay_draft: dhcp_relay_ui::Draft,
    echo_destination: String,
    echo_invalid_destination: bool,
    echo_size: String,
    echo_invalid_size: bool,
    lab_report: Option<Result<netlab_packet_core::EchoReport, netlab_packet_core::Error>>,
    path: Option<PathBuf>,
    migrated_source: Option<PathBuf>,
    pending_file: Option<FileAction>,
    smoke_frames: Option<u8>,
    pending_open: Option<(Workspace, PathBuf, bool)>,
    file_compatibility: Option<file_compat::Assessment>,
    packet_tracer_export:
        Option<Result<netlab_project_format::packet_tracer::ScriptPreview, String>>,
    native_pkt_export: Option<Result<netlab_project_format::native_pkt::Preview, String>>,
    native_pkt_status: Option<String>,
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    native_pkt_path: String,
    drag: Option<DeviceDrag>,
    diagram: canvas_ui::DiagramEdit,
    clipboard: schematic_clipboard::Clipboard,
    camera: canvas_ui::Camera,
    appearance_settings: appearance::Preference,
    topology_search: topology_search::Controls,
    minimap: minimap::Controls,
    workspace_view: workspace_view::Preference,
    presentation: presentation::Presentation,
    allow_close: bool,
    recovery: recovery::Recovery,
    notice: Option<Text>,
}

impl Desktop {
    fn new(ctx: &Context, backend: String) -> Self {
        Self::with_recovery(ctx, backend, recovery::Recovery::new())
    }

    fn with_recovery(ctx: &Context, backend: String, recovery: recovery::Recovery) -> Self {
        appearance::install(ctx);
        ctx.set_theme(egui::Theme::Dark);
        Self {
            brand: branding::header(ctx),
            workspace: Workspace::new(),
            locale: Locale::En,
            backend,
            dark: true,
            inspector_left: false,
            inspector_visible: true,
            device_windows: Default::default(),
            device_pages: Default::default(),
            voip_editors: BTreeMap::new(),
            router_configs: BTreeMap::new(),
            management_editors: BTreeMap::new(),
            vlan_drafts: Default::default(),
            discovery_drafts: Default::default(),
            port_security_drafts: Default::default(),
            dhcp_snooping_drafts: Default::default(),
            subinterface_drafts: Default::default(),
            wireless_editors: Default::default(),
            svi_drafts: Default::default(),
            discovery_monitor: Default::default(),
            aggregation_drafts: Default::default(),
            tree_drafts: Default::default(),
            aggregation_monitor: Default::default(),
            tree_monitor: Default::default(),
            focus_device_window: None,
            terminals: Default::default(),
            computers: Default::default(),
            servers: Default::default(),
            hostname_drafts: Default::default(),
            interface_drafts: Default::default(),
            pending_port: None,
            cable_tool: Default::default(),
            placement_tool: None,
            repeat_tool: false,
            shift_click: Default::default(),
            custom_catalog: Default::default(),
            custom_resize: Default::default(),
            selected_cable: None,
            cable_effects_draft: None,
            rename: None,
            lab_open: false,
            ping_mode: PingMode::default(),
            pdu_source: None,
            pdu_target: None,
            pdu_event: None,
            pdu_filter: EventFilter::default(),
            pdu_session: None,
            pdu_completed: None,
            pdu_revision: 0,
            pdu_wireless_revision: 0,
            pdu_playback: None,
            pdu_speed: Default::default(),
            serial_result: None,
            ipv4_edit: None,
            route_draft: Default::default(),
            nat_draft: Default::default(),
            firewall_draft: Default::default(),
            ipv6_router_draft: Default::default(),
            rip_draft: Default::default(),
            ospf_draft: Default::default(),
            eigrp_draft: Default::default(),
            hsrp_draft: Default::default(),
            dhcp_relay_draft: Default::default(),
            echo_destination: String::new(),
            echo_invalid_destination: false,
            echo_size: "32".into(),
            echo_invalid_size: false,
            lab_report: None,
            path: None,
            migrated_source: None,
            pending_file: None,
            smoke_frames: None,
            pending_open: None,
            file_compatibility: None,
            packet_tracer_export: None,
            native_pkt_export: None,
            native_pkt_status: None,
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            native_pkt_path: String::new(),
            drag: None,
            diagram: Default::default(),
            clipboard: Default::default(),
            camera: Default::default(),
            appearance_settings: Default::default(),
            topology_search: Default::default(),
            minimap: Default::default(),
            workspace_view: Default::default(),
            presentation: Default::default(),
            allow_close: false,
            recovery,
            notice: None,
        }
    }

    fn history(&mut self, redo: bool) {
        if self.pending_file.is_none() && self.workspace.history(redo) {
            if !self.workspace.dirty {
                self.recovery.clear_current();
            }
            self.drag = None;
            self.diagram = Default::default();
            self.pending_port = None;
            self.cable_tool.cancel();
            self.placement_tool = None;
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

    fn add_catalog_equipment(
        &mut self,
        kind: Kind,
        model: Option<EquipmentModel>,
        layout: Option<CustomLayout>,
    ) -> bool {
        if layout.is_some_and(|layout| !layout.valid_for(kind.profile())) {
            return false;
        }
        self.cable_tool.cancel();
        self.drag = None;
        self.pending_port = None;
        self.selected_cable = None;
        let tool = canvas_ui::Placement {
            kind,
            model,
            layout,
        };
        self.placement_tool = (self.placement_tool != Some(tool)).then_some(tool);
        self.repeat_tool = false;
        self.diagram.note_mode = false;
        self.diagram.selected.clear();
        true
    }

    fn catalog(&mut self, ctx: &Context) {
        let locale = self.locale;
        let tr = |key| locale.get(key);
        egui::SidePanel::left("catalog")
            .exact_width(178.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("equipment-palette")
                    .show(ui, |ui| {
                        ui.add_space(5.0);
                        ui.heading(tr(Text::Devices));
                        ui.add_space(4.0);
                        for (kind, label) in [
                            (Kind::Pc, Text::AddPc),
                            (Kind::Server, Text::AddServer),
                            (Kind::Switch, Text::AddSwitch),
                            (Kind::Router, Text::AddRouter),
                        ] {
                            // Russian Add… labels overflow the compact catalog row.
                            let caption = if self.locale == Locale::Ru {
                                tr(kind.label())
                            } else {
                                tr(label)
                            };
                            let selected = self.placement_tool
                                == Some(canvas_ui::Placement {
                                    kind,
                                    model: None,
                                    layout: None,
                                });
                            let response =
                                canvas_ui::device_button(ui, kind, None, caption, tr(label));
                            let response = if selected {
                                response.highlight()
                            } else {
                                response
                            };
                            if response.clicked() {
                                self.cable_tool.cancel();
                                self.pending_port = None;
                                self.selected_cable = None;
                                self.notice = (!self.add_catalog_equipment(kind, None, None))
                                    .then_some(Text::QueueError);
                            }
                        }
                        for (model, name_en, name_ru, add_en, add_ru) in [
                            (
                                EquipmentModel::IpPhone,
                                "IP Phone",
                                "IP-телефон",
                                "Add IP Phone",
                                "Добавить IP-телефон",
                            ),
                            (
                                EquipmentModel::Laptop,
                                "Laptop",
                                "Ноутбук",
                                "Add laptop with Wi-Fi",
                                "Добавить ноутбук с Wi-Fi",
                            ),
                            (
                                EquipmentModel::Smartphone,
                                "Smartphone",
                                "Смартфон",
                                "Add Wi-Fi smartphone",
                                "Добавить смартфон с Wi-Fi",
                            ),
                            (
                                EquipmentModel::WirelessAccessPoint,
                                "Wi-Fi access point",
                                "Точка доступа Wi-Fi",
                                "Add Wi-Fi access point",
                                "Добавить точку доступа Wi-Fi",
                            ),
                            (
                                EquipmentModel::InternetCloud,
                                "Internet Cloud",
                                "Интернет (WAN)",
                                "Add Internet Cloud",
                                "Добавить Интернет (WAN)",
                            ),
                        ] {
                            let kind = Kind::from(model.profile());
                            let selected = self.placement_tool
                                == Some(canvas_ui::Placement {
                                    kind,
                                    model: Some(model),
                                    layout: None,
                                });
                            let response = canvas_ui::device_button(
                                ui,
                                kind,
                                Some(model),
                                services::label(self.locale, name_en, name_ru),
                                services::label(self.locale, add_en, add_ru),
                            );
                            let response = if selected {
                                response.highlight()
                            } else {
                                response
                            };
                            if response.clicked() {
                                self.cable_tool.cancel();
                                self.pending_port = None;
                                self.selected_cable = None;
                                self.notice =
                                    (!self.add_catalog_equipment(kind, Some(model), None))
                                        .then_some(Text::QueueError);
                            }
                        }
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.heading(services::label(self.locale, "Connections", "Соединения"));
                            if self.cable_tool.active()
                                && ui
                                    .small_button("×")
                                    .on_hover_text(tr(Text::CancelLink))
                                    .clicked()
                            {
                                self.cable_tool.cancel();
                            }
                        });
                        for cable in canvas_ui::Cable::ALL {
                            if canvas_ui::cable_button(
                                ui,
                                cable,
                                self.locale,
                                self.cable_tool.cable == Some(cable),
                            )
                            .clicked()
                            {
                                self.drag = None;
                                self.pending_port = None;
                                self.selected_cable = None;
                                self.placement_tool = None;
                                self.repeat_tool = false;
                                self.diagram.note_mode = false;
                                self.diagram.selected.clear();
                                self.cable_tool.choose(cable);
                            }
                        }
                        ui.add_space(6.0);
                        ui.separator();
                        ui.collapsing(tr(Text::EquipmentModels), |ui| {
                            for model in [
                                EquipmentModel::Switch2960,
                                EquipmentModel::Router4331,
                                EquipmentModel::Router2811,
                                EquipmentModel::GenericL3Switch,
                                EquipmentModel::GenericFiberSwitch,
                                EquipmentModel::GenericPoeSwitch,
                            ] {
                                let button = if model.supports_svi() {
                                    ui.button(tr(Text::AddGenericL3))
                                        .on_hover_text(tr(Text::GenericL3Hint))
                                } else if model == EquipmentModel::GenericFiberSwitch {
                                    ui.button(tr(Text::AddGenericFiber))
                                        .on_hover_text(tr(Text::FiberCable))
                                } else {
                                    ui.button(model.name())
                                };
                                if button.clicked() {
                                    self.cable_tool.cancel();
                                    self.selected_cable = None;
                                    self.notice = (!self.add_catalog_equipment(
                                        Kind::from(model.profile()),
                                        Some(model),
                                        None,
                                    ))
                                    .then_some(Text::QueueError);
                                }
                            }
                            for (kind, key) in [
                                (Kind::Hub, Text::AddHub),
                                (Kind::Repeater, Text::AddRepeater),
                                (Kind::Bridge, Text::AddBridge),
                            ] {
                                if ui.button(tr(key)).clicked() {
                                    self.cable_tool.cancel();
                                    self.selected_cable = None;
                                    self.notice = (!self.add_catalog_equipment(kind, None, None))
                                        .then_some(Text::QueueError);
                                }
                            }
                            if let Some((profile, layout)) =
                                self.custom_catalog.show(ui, self.locale)
                            {
                                self.cable_tool.cancel();
                                self.selected_cable = None;
                                self.notice = (!self.add_catalog_equipment(
                                    Kind::from(profile),
                                    None,
                                    Some(layout),
                                ))
                                .then_some(Text::QueueError);
                            }
                        });
                    });
            });
    }

    fn ping_lab(&mut self, ctx: &Context) {
        if self.pdu_revision != self.workspace.revision
            || self.pdu_wireless_revision != self.workspace.wireless.revision()
        {
            self.pdu_revision = self.workspace.revision;
            self.pdu_wireless_revision = self.workspace.wireless.revision();
            self.lab_report = None;
            if self.pdu_session.take().is_some() {
                self.pdu_event = None;
                self.pdu_playback = None;
            }
            self.pdu_completed = None;
        }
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
                    archive_completed_pdu(&mut self.pdu_session, &mut self.pdu_completed);
                    self.pdu_playback = None;
                }
                ui.separator();
                match self.ping_mode {
                    PingMode::Simple => {
                        let topology = &self.workspace.topology;
                        let address = |id| {
                            self.workspace
                                .service_host_ipv4(id)
                                .map(|addr| addr.address())
                        };
                        let devices: Vec<_> = topology
                            .nodes()
                            .filter_map(|(id, node)| {
                                let ip = address(id)?;
                                Some((id, node.name.as_str(), ip))
                            })
                            .collect();
                        if devices.len() < 2 {
                            ui.label(tr(Text::PduNeedHosts));
                        }
                        let previous_pair = (self.pdu_source, self.pdu_target);
                        let can_change_selection =
                            self.pdu_session.as_ref().is_none_or(|p| p.is_complete());
                        ui.add_enabled_ui(can_change_selection, |ui| {
                            if !devices.iter().any(|&(id, ..)| Some(id) == self.pdu_source) {
                                self.pdu_source = self.workspace.selected.filter(|selected| {
                                    devices.iter().any(|&(id, ..)| id == *selected)
                                });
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
                        });
                        if previous_pair != (self.pdu_source, self.pdu_target) {
                            self.lab_report = None;
                            self.pdu_event = None;
                            archive_completed_pdu(&mut self.pdu_session, &mut self.pdu_completed);
                            self.pdu_playback = None;
                        }
                        let pair = self
                            .pdu_source
                            .zip(self.pdu_target)
                            .and_then(|(source, target)| Some((source, address(target)?)));
                        ui.horizontal_wrapped(|ui| {
                            let ready = pair.is_some()
                                && self.pdu_session.as_ref().is_none_or(|p| p.is_complete());
                            let send = ui.add_enabled(ready, egui::Button::new(tr(Text::PduSend)));
                            let paused =
                                ui.add_enabled(ready, egui::Button::new(tr(Text::PduStartPaused)));
                            if (send.clicked() || paused.clicked())
                                && let Some((source, ip)) = pair
                            {
                                self.pdu_event = None;
                                self.pdu_playback = None;
                                let started = self.workspace.start_pdu_ipv4(source, ip);
                                archive_completed_pdu(
                                    &mut self.pdu_session,
                                    &mut self.pdu_completed,
                                );
                                match started {
                                    Ok(mut session) => {
                                        if let Some(previous) = &self.pdu_completed {
                                            session.inherit_access_security(previous);
                                        }
                                        if send.clicked() {
                                            self.pdu_playback = Some(pdu_playback::Run::Fast);
                                        }
                                        self.lab_report = None;
                                        self.pdu_session = Some(session);
                                    }
                                    Err(error) => {
                                        self.lab_report = Some(Err(error));
                                    }
                                }
                            }
                        });
                        let mut reset = false;
                        if let Some(session) = self.pdu_session.as_mut() {
                            ui.horizontal_wrapped(|ui| {
                                let playing = self.pdu_playback.is_some();
                                let incomplete = !session.is_complete();
                                let clock = Instant::now();
                                if ui
                                    .add_enabled(
                                        incomplete && !playing,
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
                                    .add_enabled(incomplete, egui::Button::new(tr(play_pause)))
                                    .clicked()
                                {
                                    self.pdu_event = None;
                                    self.pdu_playback = (!playing)
                                        .then(|| pdu_playback::Run::realtime(clock, session.now()));
                                }
                                if ui
                                    .add_enabled(
                                        incomplete
                                            && !matches!(
                                                self.pdu_playback,
                                                Some(pdu_playback::Run::Fast)
                                            ),
                                        egui::Button::new(services::label(
                                            self.locale,
                                            "Fast forward",
                                            "Ускорить",
                                        )),
                                    )
                                    .clicked()
                                {
                                    self.pdu_event = None;
                                    self.pdu_playback = Some(pdu_playback::Run::Fast);
                                }
                                let before = self.pdu_speed;
                                egui::ComboBox::from_id_salt("pdu-speed")
                                    .selected_text(self.pdu_speed.label())
                                    .show_ui(ui, |ui| {
                                        for speed in pdu_playback::Speed::VALUES {
                                            ui.selectable_value(
                                                &mut self.pdu_speed,
                                                speed,
                                                speed.label(),
                                            );
                                        }
                                    })
                                    .response
                                    .on_hover_text(services::label(
                                        self.locale,
                                        "Playback speed",
                                        "Скорость воспроизведения",
                                    ));
                                if before != self.pdu_speed
                                    && matches!(
                                        self.pdu_playback,
                                        Some(pdu_playback::Run::Realtime { .. })
                                    )
                                {
                                    self.pdu_playback =
                                        Some(pdu_playback::Run::realtime(clock, session.now()));
                                }
                                reset = ui
                                    .button(services::label(
                                        self.locale,
                                        "Reset probe",
                                        "Сбросить пробу",
                                    ))
                                    .clicked();
                                if !reset && let Some(run) = self.pdu_playback {
                                    run.pump(session, self.pdu_speed, clock);
                                    if session.is_complete() {
                                        self.pdu_playback = None;
                                    } else {
                                        ctx.request_repaint_after(pdu_playback::REFRESH);
                                    }
                                }
                                ui.label(format!("{}: {}", tr(Text::PduLiveTime), session.now().0));
                            });
                        }
                        if reset {
                            self.pdu_session = None;
                            self.pdu_completed = None;
                            self.pdu_playback = None;
                            self.pdu_event = None;
                            self.lab_report = None;
                        }
                    }
                    PingMode::Address => {
                        if let Some((source, ip)) = self
                            .workspace
                            .selected
                            .and_then(|id| self.workspace.service_host_ipv4(id).map(|ip| (id, ip)))
                        {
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
                                            &self.workspace.service_project(),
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
                        if report.trace_omitted > 0 {
                            ui.label(format!(
                                "{}: {}",
                                tr(Text::TraceTruncated),
                                report.trace_omitted
                            ));
                        }
                        if self.workspace_view.mode().advanced() && !report.ports.is_empty() {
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
                            if self.workspace_view.mode().advanced() {
                                packet_headers(ui, self.locale, entry.action);
                            }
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
        if !self.inspector_visible
            || (self.workspace.selected.is_none() && self.selected_cable.is_none())
        {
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
                egui::ScrollArea::vertical()
                    .id_salt("inspector-scroll")
                    .show(ui, |ui| {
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
                        if cable.is_none_or(|(_, link)| link.medium != Medium::Copper) {
                            self.cable_effects_draft = None;
                        }
                        if let Some((id, cable)) = cable {
                            ui.label(format!(
                                "{} · {:?} #{}",
                                tr(Text::Cable),
                                cable.medium,
                                id.get()
                            ));
                            if cable.medium == Medium::Fiber {
                                ui.label(tr(Text::FiberCable));
                            }
                            for end in cable.ends {
                                if let Some(node) = self.workspace.topology.node(end.node) {
                                    let label = node
                                        .port(end.port)
                                        .map(|p| {
                                            port_label(
                                                node.model.is_some()
                                                    || node.custom_layout().is_some(),
                                                end.port,
                                                p,
                                            )
                                        })
                                        .unwrap_or_default();
                                    ui.label(format!("{} · {label}", node.name));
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
                                let revision = self.workspace.revision;
                                let (_, _, mut draft) = self
                                    .cable_effects_draft
                                    .filter(|(link, rev, _)| *link == id && *rev == revision)
                                    .unwrap_or((id, revision, cable.copper_effects));
                                if let Some(effects) = copper_effects_editor(
                                    ui,
                                    self.locale,
                                    id,
                                    cable.copper_effects,
                                    &mut draft,
                                ) {
                                    self.notice = (!self
                                        .workspace
                                        .change(Change::SetLinkEffects { link: id, effects }))
                                    .then_some(Text::QueueError);
                                    self.cable_effects_draft = None;
                                } else {
                                    self.cable_effects_draft = Some((id, revision, draft));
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
                                        node.model.map_or_else(
                                            || tr(Kind::from(node.profile).label()),
                                            EquipmentModel::name
                                        )
                                    ))
                                    .strong(),
                                );
                                let profile = node.profile;
                                let model = node.model;
                                let canonical_ports =
                                    model.is_some() || node.custom_layout().is_some();
                                let node_name = node.name.clone();
                                let mut powered =
                                    self.workspace.topology.powered(id).unwrap_or_default();
                                if ui.checkbox(&mut powered, tr(Text::DevicePowered)).changed() {
                                    let previous = self.workspace.topology.clone();
                                    if self.workspace.topology.set_power(id, powered).is_ok() {
                                        self.workspace.record_if_changed(previous);
                                    }
                                }
                                if let Some(result) = self.custom_resize.show(
                                    ui,
                                    self.locale,
                                    &mut self.workspace,
                                    id,
                                ) {
                                    self.notice = match result {
                                        Ok(()) => {
                                            if self.pending_port.is_some_and(|end| {
                                                end.node == id
                                                    && self
                                                        .workspace
                                                        .topology
                                                        .node(id)
                                                        .is_none_or(|n| n.port(end.port).is_none())
                                            }) {
                                                self.pending_port = None;
                                            }
                                            None
                                        }
                                        Err(netlab_topology::Error::CustomPortInUse) => {
                                            Some(Text::CustomPortInUse)
                                        }
                                        Err(
                                            netlab_topology::Error::CustomLayoutRequiresPowerOff,
                                        ) => Some(Text::CustomPowerOff),
                                        Err(netlab_topology::Error::InvalidCustomLayout) => {
                                            Some(Text::CustomInvalid)
                                        }
                                        Err(_) => Some(Text::QueueError),
                                    };
                                }
                                if model == Some(EquipmentModel::Router4331) {
                                    ui.collapsing(tr(Text::HardwareSlots), |ui| {
                                        if powered {
                                            ui.weak(tr(Text::NimPowerOff));
                                        }
                                        for (number, slot) in [(1, NimSlot::One), (2, NimSlot::Two)]
                                        {
                                            let current = self
                                                .workspace
                                                .topology
                                                .node(id)
                                                .and_then(|device| device.nim_module(slot));
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(format!(
                                                    "{number} · {}",
                                                    current
                                                        .map_or(tr(Text::SlotEmpty), |_| "NIM-2T")
                                                ));
                                                let (label, module) = if current.is_some() {
                                                    (Text::RemoveNim, None)
                                                } else {
                                                    (Text::InstallNim, Some(NimModule::Serial2T))
                                                };
                                                if ui
                                                    .add_enabled(
                                                        !powered,
                                                        egui::Button::new(tr(label)),
                                                    )
                                                    .clicked()
                                                {
                                                    self.notice = match self
                                                .workspace
                                                .set_nim_module(id, slot, module)
                                            {
                                                Ok(()) => {
                                                    if self.pending_port.is_some_and(|endpoint| {
                                                        endpoint.node == id
                                                            && self
                                                                .workspace
                                                                .topology
                                                                .node(id)
                                                                .is_none_or(|device| {
                                                                    device
                                                                        .port(endpoint.port)
                                                                        .is_none()
                                                                })
                                                    }) {
                                                        self.pending_port = None;
                                                    }
                                                    None
                                                }
                                                Err(
                                                    netlab_topology::Error::NimRequiresPowerOff,
                                                ) => Some(Text::NimPowerOff),
                                                Err(netlab_topology::Error::PortOccupied) => {
                                                    Some(Text::NimDisconnect)
                                                }
                                                Err(netlab_topology::Error::NimPortConfigured) => {
                                                    Some(Text::NimClearConfig)
                                                }
                                                Err(_) => Some(Text::QueueError),
                                            };
                                                }
                                            });
                                        }
                                    });
                                }
                                let Some(ports) = self
                                    .workspace
                                    .topology
                                    .node(id)
                                    .map(|device| device.ports())
                                else {
                                    return;
                                };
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
                                let mut connect = None;
                                let mut disconnect = None;
                                egui::CollapsingHeader::new(services::label(
                                    self.locale,
                                    "Ports / manual connection",
                                    "Порты / ручное подключение",
                                ))
                                .id_salt(("manual-ports", id.get()))
                                .default_open(self.pending_port.is_some())
                                .show(ui, |ui| {
                                    ui.label(tr(if self.pending_port.is_some() {
                                        Text::PickPort
                                    } else {
                                        Text::ConnectPort
                                    }));
                                    if self.pending_port.is_some()
                                        && ui.button(tr(Text::CancelLink)).clicked()
                                    {
                                        self.pending_port = None;
                                    }
                                    let list = |ui: &mut egui::Ui| {
                                        for (port, descriptor) in ports.iter() {
                                            let end = Endpoint { node: id, port };
                                            let label =
                                                port_label(canonical_ports, port, descriptor);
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
                                                    .button(format!(
                                                        "{label} · {}",
                                                        tr(Text::Disconnect)
                                                    ))
                                                    .clicked()
                                            {
                                                connect = None;
                                                disconnect = Some(link);
                                            }
                                        }
                                    };
                                    egui::ScrollArea::vertical()
                                        .id_salt(("model-connectors", id.get()))
                                        .max_height(136.0)
                                        .show(ui, list);
                                });
                                if let Some(link) = disconnect {
                                    self.workspace.change(Change::Disconnect(link));
                                }
                                if let Some(end) = connect {
                                    self.cable_tool.cancel();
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
                                        self.ipv4_edit = Some((
                                            id,
                                            ConfigDraft::default(),
                                            ConfigDraft::default(),
                                        ));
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
                                    self.nat_draft
                                        .show(ui, &mut self.workspace, id, self.locale);
                                    self.firewall_draft.show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                    );
                                    firewall_monitor::show(
                                        ui,
                                        &self.workspace.topology,
                                        id,
                                        self.locale,
                                        self.pdu_session.as_ref(),
                                    );
                                    self.route_draft
                                        .show(ui, &mut self.workspace, id, self.locale);
                                    self.ipv6_router_draft.show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                    );
                                    self.rip_draft
                                        .show(ui, &mut self.workspace, id, self.locale);
                                    ospf_ui::show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                        &mut self.ospf_draft,
                                    );
                                    eigrp_ui::show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                        &mut self.eigrp_draft,
                                    );
                                    hsrp_ui::show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                        &mut self.hsrp_draft,
                                    );
                                    self.dhcp_relay_draft.show(
                                        ui,
                                        &mut self.workspace,
                                        id,
                                        self.locale,
                                    );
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
                                                .gui_console()
                                                .cli_set_running_hostname(
                                                    id,
                                                    (!value.is_empty()).then(|| value.to_owned()),
                                                )
                                                .is_err();
                                            if !draft.invalid {
                                                self.workspace.record_if_changed(previous);
                                            }
                                        }
                                    }

                                    let mut selected = None;
                                    if model.is_some() {
                                        let key = ui.id().with(("model-port-selection", id.get()));
                                        let mut index = ui
                                            .data_mut(|data| data.get_temp::<u16>(key))
                                            .unwrap_or(0);
                                        if ports
                                            .get(index)
                                            .is_none_or(|port| port.medium == Medium::Console)
                                        {
                                            index = ports
                                                .iter()
                                                .find_map(|(id, port)| {
                                                    (port.medium != Medium::Console).then_some(id)
                                                })
                                                .unwrap_or_default();
                                        }
                                        if let Some(port) = ports.get(index) {
                                            egui::ComboBox::from_id_salt(key)
                                                .selected_text(port.name)
                                                .show_ui(ui, |ui| {
                                                    for (i, port) in
                                                        ports.iter().filter(|(_, port)| {
                                                            port.medium != Medium::Console
                                                        })
                                                    {
                                                        ui.selectable_value(
                                                            &mut index, i, port.name,
                                                        );
                                                    }
                                                });
                                        }
                                        ui.data_mut(|data| data.insert_temp(key, index));
                                        selected = Some(index);
                                    }
                                    for (port, descriptor) in ports.iter() {
                                        if selected.is_some_and(|index| index != port) {
                                            continue;
                                        }
                                        let endpoint = Endpoint { node: id, port };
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
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(port_label(canonical_ports, port, descriptor));
                                            if ui
                                                .checkbox(&mut enabled, tr(Text::RunningEnabled))
                                                .changed()
                                            {
                                                let previous = self.workspace.topology.clone();
                                                let _ = self
                                                    .workspace
                                                    .gui_console()
                                                    .cli_set_running_port(endpoint, enabled);
                                                self.workspace.record_if_changed(previous);
                                            }
                                            ui.label(tr(if startup {
                                                Text::StartupEnabled
                                            } else {
                                                Text::StartupDisabled
                                            }));
                                        });
                                        if let Some(state) =
                                            self.workspace.topology.link_state(endpoint)
                                        {
                                            ui.label(tr(link_state_label(state)));
                                        }
                                        if self.workspace.topology.permits_interface_ipv4(endpoint)
                                        {
                                            ui.push_id(("interface-ipv4", id.get(), port), |ui| {
                                                let draft = self
                                                    .interface_drafts
                                                    .entry(endpoint)
                                                    .or_default();
                                                draft.update(format_ipv4(
                                                    self.workspace
                                                        .topology
                                                        .interface_ipv4(endpoint, false),
                                                ));
                                                if let Some(name) =
                                                    netlab_device_cli::device_interface_name(
                                                        &self.workspace.topology,
                                                        id,
                                                        port,
                                                    )
                                                {
                                                    ui.weak(name);
                                                }
                                                if draft.show(
                                                    ui,
                                                    self.locale,
                                                    Text::InterfaceAddress,
                                                    24,
                                                ) {
                                                    let previous = self.workspace.topology.clone();
                                                    draft.invalid = parse_ipv4(&draft.input)
                                                        .and_then(|value| {
                                                            self.workspace
                                                                .gui_console()
                                                                .cli_set_running_interface_ipv4(
                                                                    endpoint, value,
                                                                )
                                                                .map_err(|_| ())
                                                        })
                                                        .is_err();
                                                    if !draft.invalid {
                                                        self.workspace.record_if_changed(previous);
                                                    }
                                                }
                                            });
                                        }

                                        if profile.repeats_copper() {
                                            ui.weak(tr(Text::HubFixedEthernet));
                                        } else if let Some(settings) =
                                            self.workspace.topology.copper_settings(endpoint, false)
                                        {
                                            ui.push_id(("ethernet", id.get(), port), |ui| {
                                                ui.collapsing(tr(Text::Ethernet), |ui| {
                                                    let speed_limit = self
                                                        .workspace
                                                        .topology
                                                        .node(id)
                                                        .and_then(|node| {
                                                            node.max_copper_speed(endpoint.port)
                                                        })
                                                        .unwrap_or_default();
                                                    let updated = copper_settings_editor(
                                                        ui,
                                                        self.locale,
                                                        settings,
                                                        speed_limit,
                                                    );
                                                    if updated != settings {
                                                        let previous =
                                                            self.workspace.topology.clone();
                                                        if self
                                                            .workspace
                                                            .gui_console()
                                                            .cli_set_running_copper(
                                                                endpoint, updated,
                                                            )
                                                            .is_ok()
                                                        {
                                                            self.workspace
                                                                .record_if_changed(previous);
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
                                                .show_ui(ui, |ui| {
                                                    ui.selectable_value(
                                                        &mut rate,
                                                        None,
                                                        label(None),
                                                    );
                                                    for value in netlab_topology::SERIAL_CLOCK_RATES
                                                        .map(Some)
                                                    {
                                                        ui.selectable_value(
                                                            &mut rate,
                                                            value,
                                                            label(value),
                                                        );
                                                    }
                                                });
                                                if rate != serial.clock_bps {
                                                    let previous = self.workspace.topology.clone();
                                                    if self
                                                        .workspace
                                                        .gui_console()
                                                        .cli_set_running_clock(endpoint, rate)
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
                                                    Err(
                                                        netlab_packet_core::serial::Error::LinkDown(
                                                            state,
                                                        ),
                                                    ) => format!(
                                                        "{} · {}",
                                                        tr(Text::SerialTransferError),
                                                        tr(link_state_label(*state))
                                                    ),
                                                    Err(_) => {
                                                        tr(Text::SerialTransferError).to_owned()
                                                    }
                                                };
                                                ui.label(summary);
                                            }
                                        }
                                    }
                                });
                                ui.collapsing(tr(Text::StartupSettings), |ui| {
                                    ui.weak(tr(Text::StartupScope));
                                    if ui.button(tr(Text::SaveStartup)).clicked() {
                                        let previous = self.workspace.topology.clone();
                                        let _ = self
                                            .workspace
                                            .gui_console()
                                            .cli_copy_running_to_startup(id);
                                        self.workspace.record_if_changed(previous);
                                    }
                                    if ui.button(tr(Text::RestoreStartup)).clicked() {
                                        let previous = self.workspace.topology.clone();
                                        let _ =
                                            self.workspace.gui_console().cli_restore_startup(id);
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
            });
    }

    fn queue_open(&mut self, path: PathBuf) {
        if self.pending_file.is_some() {
            return;
        }
        match file_compat::probe(&path) {
            Ok(opened) => {
                let migrated = opened.migrated;
                if let Some(workspace) = Workspace::with_opened(opened) {
                    self.file_compatibility = None;
                    self.pending_open = Some((workspace, path, migrated));
                    self.file_action(FileAction::Open);
                } else {
                    self.file_compatibility = Some(file_compat::Assessment::InvalidNative);
                }
            }
            Err(reason) => self.file_compatibility = Some(reason),
        }
    }

    fn cancel_file_action(&mut self) {
        self.pending_file = None;
        self.pending_open = None;
    }

    fn file_action(&mut self, action: FileAction) {
        if !matches!(action, FileAction::Open) {
            self.pending_open = None;
        }
        if self.workspace.dirty {
            self.pending_file = Some(action);
        } else {
            self.apply_file_action(action);
        }
    }

    fn apply_file_action(&mut self, action: FileAction) {
        let (ws, path, migrated_source, recovered_draft) = match action {
            FileAction::Quit => {
                self.recovery.clear_current();
                self.allow_close = true;
                return;
            }
            FileAction::New => (Workspace::new(), None, None, None),
            FileAction::Recover => {
                let Some((draft_path, opened)) = self.recovery.restore_candidate_with_leases()
                else {
                    self.notice = Some(Text::FileError);
                    return;
                };
                let Some(mut ws) = Workspace::with_opened(opened) else {
                    self.notice = Some(Text::FileError);
                    return;
                };
                ws.detach_checkpoint(true);
                (ws, None, None, Some(draft_path))
            }
            FileAction::Open => match self.pending_open.take() {
                Some((mut ws, path, true)) => {
                    // There is no current-format save point for this source.
                    ws.detach_checkpoint(false);
                    (ws, None, Some(path), None)
                }
                Some((ws, path, false)) => (ws, Some(path), None, None),
                None => return,
            },
        };
        self.recovery.clear_current();
        if let Some(path) = recovered_draft {
            self.recovery
                .adopt_with_leases(path, &ws.topology, &ws.lease_hints());
        }
        self.workspace = ws;
        self.topology_search = Default::default();
        self.minimap.visible = None;
        self.cable_effects_draft = None;
        self.route_draft = Default::default();
        self.nat_draft = Default::default();
        self.firewall_draft = Default::default();
        self.ipv6_router_draft = Default::default();
        self.rip_draft = Default::default();
        self.ospf_draft = Default::default();
        self.eigrp_draft = Default::default();
        self.hsrp_draft = Default::default();
        self.serial_result = None;
        self.ipv4_edit = None;
        self.lab_report = None;
        self.pdu_session = None;
        self.pdu_completed = None;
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
        self.diagram = Default::default();
        self.clipboard.cancel_pending_paste();
        self.camera = Default::default();
        self.camera.fit_next = self.workspace.topology.nodes().next().is_some();
        self.path = path;
        self.migrated_source = migrated_source;
        self.device_windows.clear();
        self.device_pages.clear();
        self.focus_device_window = None;
        self.terminals.clear();
        self.voip_editors.clear();
        self.router_configs.clear();
        self.management_editors.clear();
        self.vlan_drafts.clear();
        self.discovery_drafts.clear();
        self.port_security_drafts.clear();
        self.dhcp_snooping_drafts.clear();
        self.subinterface_drafts.clear();
        self.wireless_editors.clear();
        self.svi_drafts.clear();
        self.discovery_monitor = Default::default();
        self.aggregation_drafts.clear();
        self.tree_drafts.clear();
        self.aggregation_monitor = Default::default();
        self.tree_monitor = Default::default();
        self.computers.clear();
        self.servers.clear();
        self.hostname_drafts.clear();
        self.interface_drafts.clear();
        self.custom_resize = Default::default();
        self.pending_port = None;
        self.cable_tool.cancel();
        self.placement_tool = None;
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
        match netlab_project_format::save_with_lease_hints(
            &path,
            &self.workspace.topology,
            &self.workspace.lease_hints(),
        ) {
            Ok(()) => {
                self.workspace.mark_saved();
                self.recovery.clear_current();
                self.path = Some(path);
                self.notice = Some(Text::Saved);
            }
            Err(_) => self.notice = Some(Text::FileError),
        }
    }

    fn canvas(&mut self, ctx: &Context) {
        self.prepare_schematic_input(ctx);
        let repeat_click = ctx.input(|input| self.shift_click.observe(input));
        self.cable_tool.reconcile(&self.workspace.topology);
        let now = ctx.input(|i| i.time);
        self.diagram.observe_links(&self.workspace.topology, now);
        self.diagram
            .selected
            .retain(|id| self.workspace.topology.node(*id).is_some());
        if let Some(id) = self.workspace.selected
            && !self.diagram.selected.contains(&id)
        {
            self.diagram.selected.clear();
            self.diagram.selected.insert(id);
        }
        let advanced = self.workspace_view.mode().advanced();
        let mut note_change = None;
        let mut bend_change = None;
        let mut group_move = None;
        if self.pending_file.is_some()
            || ((self.cable_tool.active()
                || self.placement_tool.is_some()
                || self.diagram.note_mode
                || self.diagram.bend_drag.is_some()
                || self.diagram.marquee.is_some()
                || !self.diagram.selected.is_empty())
                && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape)))
        {
            self.cable_tool.cancel();
            self.placement_tool = None;
            self.diagram.note_mode = false;
            self.diagram.marquee = None;
            self.diagram.note_drag = None;
            self.diagram.bend_drag = None;
            self.diagram.selected.clear();
            self.drag = None;
        }
        let mut place_at = None;
        let locale = self.locale;
        let tr = |key| locale.get(key);
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading(tr(Text::Workspace));
                ui.separator();
                let enabled = self.drag.is_none();
                if ui
                    .add_enabled(enabled, egui::Button::new("−"))
                    .on_hover_text(tr(Text::ZoomOut))
                    .clicked()
                {
                    self.camera.toolbar_zoom(self.camera.zoom / 1.25);
                }
                if ui
                    .add_enabled(
                        enabled,
                        egui::Button::new(format!("{:.0}%", self.camera.zoom * 100.0)),
                    )
                    .on_hover_text(tr(Text::ResetZoom))
                    .clicked()
                {
                    self.camera.toolbar_zoom(1.0);
                }
                if ui
                    .add_enabled(enabled, egui::Button::new("+"))
                    .on_hover_text(tr(Text::ZoomIn))
                    .clicked()
                {
                    self.camera.toolbar_zoom(self.camera.zoom * 1.25);
                }
                if ui
                    .add_enabled(enabled, egui::Button::new(services::label(self.locale, "Fit", "Вписать")))
                    .on_hover_text(services::label(self.locale, "Fit all devices in view", "Показать всю схему"))
                    .clicked()
                {
                    self.camera.fit_next = true;
                }
                let caption = services::label(self.locale, "Find device", "Найти устройство");
                if ui
                    .add_enabled(
                        self.pending_file.is_none(),
                        egui::Button::new(caption).selected(self.topology_search.open),
                    )
                    .clicked()
                {
                    self.topology_search.toggle();
                }
                if ui.selectable_label(self.diagram.note_mode, services::label(self.locale,"+ Note", "+ Заметка")).clicked() {
                    self.diagram.note_mode = !self.diagram.note_mode;
                    self.cable_tool.cancel(); self.placement_tool=None; self.diagram.selected.clear();
                }
                if advanced && let Some(link)=self.selected_cable && self.workspace.topology.cable_bend(link).is_some()
                    && ui.small_button(services::label(self.locale,"Straighten cable","Выпрямить кабель")).clicked() {bend_change=Some((link,None));}
                let caption = services::label(self.locale, "Minimap", "Мини-карта");
                if ui.selectable_label(!self.minimap.hidden, caption).clicked() {
                    self.minimap.hidden = !self.minimap.hidden;
                }
            });
            if self.pending_file.is_none()
                && let Some(id) = self.topology_search.show(ui, &self.workspace, self.locale)
            {
                self.workspace.selected = Some(id);
                self.diagram.selected.clear();
                self.selected_cable = None;
                self.drag = None;
                self.pending_port = None;
                self.cable_tool.cancel();
                self.placement_tool = None;
                self.topology_search.reveal = Some(id);
            }
            ui.horizontal_wrapped(|ui| {
                if self.diagram.note_mode {ui.strong(services::label(self.locale,"Click workspace to add a plain-text note · Esc to cancel","Щёлкните на поле для заметки · Esc — отмена"));}
                else if let Some(tool) = self.placement_tool {
                    let name = tool.model.map_or_else(|| tr(tool.kind.label()), EquipmentModel::name);
                    ui.label(RichText::new(format!("{name}  ·  {}", services::label(self.locale, "Click workspace to place · Shift: repeat", "Щёлкните на поле · Shift: повтор"))).strong());
                    ui.checkbox(&mut self.repeat_tool, services::label(self.locale, "Repeat", "Повтор")).on_hover_text(services::label(self.locale, "Keep placing the selected device until cancelled", "Размещать выбранное устройство до отмены"));
                    if ui.small_button(services::label(self.locale, "Cancel", "Отмена")).on_hover_text("Esc").clicked() { self.placement_tool = None; }
                } else if self.cable_tool.active() {
                    ui.label(
                        RichText::new(self.cable_tool.hint(self.locale, &self.workspace.topology))
                            .strong()
                            .color(self.cable_tool.cable.unwrap().color()),
                    );
                    ui.checkbox(&mut self.repeat_tool, services::label(self.locale, "Repeat", "Повтор")).on_hover_text(services::label(self.locale, "Keep the selected cable after each connection", "Сохранять выбранный кабель после каждого соединения"));
                    if ui
                        .small_button(tr(Text::CancelLink))
                        .on_hover_text("Esc")
                        .clicked()
                    {
                        self.cable_tool.cancel();
                    }
                } else {
                    let tip = services::label(
                        self.locale,
                        "Wheel: zoom · middle/right drag: pan · two-finger trackpad: pan · pinch: zoom",
                        "Колесо: масштаб · средняя/правая кнопка: перемещение · два пальца: перемещение · щипок: масштаб",
                    );
                    ui.weak(tr(Text::CanvasHint)).on_hover_text(tip);
                    if self.diagram.selected.len()>1 {ui.strong(format!("{} {}",self.diagram.selected.len(),services::label(self.locale,"selected","выбрано")));}
                    else {ui.weak(services::label(self.locale,"Shift: multi-select · Drag blank area: select","Shift: выбор нескольких · Рамка: перетяните пустое поле"));}
                    if advanced && self.selected_cable.is_some(){ui.weak(services::label(self.locale,"Drag cable handle to bend","Перетащите ручку кабеля для изгиба"));}

                }
            });
            ui.add_space(4.0);
            let bounds = minimap::Bounds::around(
                self.workspace
                    .topology
                    .nodes()
                    .map(|(_, node)| node.position)
                    .chain(self.workspace.topology.notes().flat_map(|(_,n)|[n.position,Position{x:n.position.x.saturating_add(220),y:n.position.y.saturating_add(180)}]))
                    .chain(self.workspace.topology.links().filter_map(|(id,_)|self.workspace.topology.cable_bend(id))),
            );
            let jump = self.minimap.show(
                ui,
                &self.workspace.topology,
                bounds,
                self.workspace.selected,
                self.locale,
                self.pending_file.is_none() && self.drag.is_none(),
            );
            let scene = if self.dark {
                Color32::from_rgb(24, 32, 40)
            } else {
                Color32::from_rgb(242, 246, 249)
            };
            let grid = if self.dark {
                Color32::from_rgb(75, 90, 104)
            } else {
                Color32::from_rgb(170, 184, 197)
            };
            egui::Frame::new()
                .fill(scene)
                .inner_margin(8)
                .show(ui, |ui| {
                    let mut move_to = None;

                    let available = ui.available_size().max(Vec2::splat(24.0));
                    let (response, painter) = ui.allocate_painter(available, Sense::hover());
                    let rect = response.rect;
                    let clipped = rect.intersect(painter.clip_rect());
                    if !clipped.is_positive() {
                        return;
                    }
                    if self.camera.fit_next {
                        self.camera.fit(rect, bounds.world_rect());
                    }
                    if let Some(target) = jump {
                        self.camera.center_on(rect, bounds.world(target));
                    }
                    if let Some(id) = self.topology_search.reveal.take()
                        && let Some(node) = self.workspace.topology.node(id)
                    {
                        let center = egui::vec2(node.position.x as f32, node.position.y as f32)
                            + canvas_ui::CANVAS_TILE * 0.5;
                        self.camera.center_on(rect, center);
                    }
                    let navigation = self.camera.handle(
                        ui,
                        rect,
                        self.pending_file.is_none() && self.drag.is_none() && self.diagram.marquee.is_none() && self.diagram.note_drag.is_none() && self.diagram.bend_drag.is_none() && !self.cable_tool.picking(),
                    );
                    self.schematic_shortcuts(ui.ctx(), ui.layer_id(), rect, clipped);
                    let mut nodes = self.workspace.topology.nodes().peekable();
                    let empty = nodes.peek().is_none() && self.workspace.topology.notes().next().is_none();
                    let camera = self.camera;
                    let scale = camera.zoom;
                    let tile_size = canvas_ui::CANVAS_TILE * scale;
                    let to_screen = |p: Position| {
                        camera.screen_at(rect, egui::vec2(p.x as f32, p.y as f32))
                    };
                    let visible = bounds.relative_view(egui::Rect::from_min_max(
                        camera.world_at(rect, clipped.min).to_pos2(),
                        camera.world_at(rect, clipped.max).to_pos2(),
                    ));
                    if self.minimap.visible != Some(visible) {
                        self.minimap.visible = Some(visible);
                        ui.ctx().request_repaint();
                    }
                    let note_rects:BTreeMap<_,_>=self.workspace.topology.notes().map(|(id,note)|{
                        let p=self.diagram.note_drag.as_ref().filter(|drag|drag.id==id).map_or(note.position,|drag|drag.preview);
                        (id,canvas_ui::note_card(&painter,to_screen(p),scale,&note.text,ui.visuals().text_color()).0)
                    }).collect();
                    let selected_handle=if advanced {self.selected_cable.and_then(|selected|{
                        let (_,link)=self.workspace.topology.links().find(|(id,_)|*id==selected)?;
                        let [a,b]=link.ends;
                        let offset=tile_size*0.5-egui::vec2(0.0,9.0*scale);
                        let ap=to_screen(self.workspace.topology.node(a.node)?.position)+offset;
                        let bp=to_screen(self.workspace.topology.node(b.node)?.position)+offset;
                        let lanes=canvas_ui::cable_lanes(&self.workspace.topology);
                        let bend=self.workspace.topology.cable_bend(selected).map(to_screen);
                        let path=canvas_ui::CablePath::bent(ap,bp,bend,lanes[&selected],scale);
                        Some((selected,bend.unwrap_or_else(||path.at(path.length()*0.5))))
                    })}else{None};
                    if self.pending_file.is_none() && !self.cable_tool.active() && self.placement_tool.is_none() && !self.diagram.note_mode && self.diagram.note_editor.is_none() && !navigation {
                        let events=ui.input(|i|i.events.clone());
                        for event in events {
                            match event {
                                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers,..} if clipped.contains(pos)&&ui.ctx().layer_id_at(pos)==Some(ui.layer_id())=>{
                                    let shift=modifiers.shift||ui.input(|i|i.modifiers.shift);
                                    if let Some((id,_))=selected_handle.filter(|(_,p)|p.distance(pos)<=11.0){
                                        let world=camera.world_at(rect,pos);
                                        self.diagram.bend_drag=Some(canvas_ui::BendDrag{id,pointer:pos,preview:Position{x:world.x.round() as i32,y:world.y.round() as i32}});continue;
                                    }
                                    if let Some((&id,_))=note_rects.iter().rev().find(|(_,card)|card.contains(pos)) && let Some(note)=self.workspace.topology.note(id){
                                        self.diagram.note_drag=Some(canvas_ui::NoteDrag{id,origin:note.position,pointer:pos,preview:note.position});continue;
                                    }
                                    let hit=self.workspace.topology.nodes().filter(|(_,node)| canvas_ui::node_hit_rect(egui::Rect::from_min_size(to_screen(node.position),tile_size),scale).contains(pos)).last();
                                    if let Some((node,data))=hit {
                                        if shift&&self.diagram.selected.contains(&node){
                                            self.diagram.selected.remove(&node);self.workspace.selected=self.diagram.selected.iter().next().copied();self.drag=None;
                                        }else{
                                            if !shift&&!self.diagram.selected.contains(&node){self.diagram.selected.clear();}
                                            self.diagram.selected.insert(node);self.workspace.selected=Some(node);self.selected_cable=None;
                                            self.drag=Some(DeviceDrag{node,origin:data.position,pointer:pos,preview:None,scale});
                                        }
                                    }else{self.diagram.marquee=Some(canvas_ui::Marquee{start:pos,end:pos,additive:shift});}
                                }
                                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,..}=>{
                                    if let Some(drag)=self.diagram.bend_drag.take(){
                                        if drag.pointer.distance(pos)>=4.0{let world=camera.world_at(rect,pos);bend_change=Some((drag.id,Some(Position{x:world.x.round() as i32,y:world.y.round() as i32})));}
                                    }else if let Some(drag)=self.diagram.note_drag.take(){
                                        let position=canvas_ui::translated(drag.origin,(pos-drag.pointer)/scale);
                                        if drag.pointer.distance(pos)>=4.0&&position!=drag.origin&&let Some(note)=self.workspace.topology.note(drag.id){note_change=Some(Change::EditNote{note:drag.id,position,text:note.text.clone()});}
                                    }else if let Some(drag)=self.drag.take(){
                                        if drag.pointer.distance(pos)>=4.0||drag.preview.is_some(){move_to=Some((drag.node,drag.position(pos)));group_move=Some((self.diagram.selected.clone(),(pos-drag.pointer)/drag.scale));}
                                    }else if let Some(marquee)=self.diagram.marquee.take(){
                                        if !marquee.additive{self.diagram.selected.clear();}
                                        if marquee.start.distance(pos)>=4.0{
                                            let area=egui::Rect::from_two_pos(marquee.start,pos);
                                            self.diagram.selected.extend(self.workspace.topology.nodes().filter(|(_,node)|area.intersects(canvas_ui::node_hit_rect(egui::Rect::from_min_size(to_screen(node.position),tile_size),scale))).map(|(id,_)|id));self.selected_cable=None;
                                        }
                                        self.workspace.selected=self.diagram.selected.iter().next().copied();
                                    }
                                }
                                egui::Event::PointerMoved(pos)=>{
                                    if let Some(drag)=&mut self.diagram.bend_drag{let world=camera.world_at(rect,pos);drag.preview=Position{x:world.x.round() as i32,y:world.y.round() as i32};}
                                    else if let Some(drag)=&mut self.diagram.note_drag{drag.preview=canvas_ui::translated(drag.origin,(pos-drag.pointer)/scale);}
                                    else if let Some(drag)=&mut self.drag&&(drag.pointer.distance(pos)>=4.0||drag.preview.is_some()){drag.preview=Some(drag.position(pos));}
                                    else if let Some(marquee)=&mut self.diagram.marquee{marquee.end=pos;}
                                }
                                egui::Event::PointerGone|egui::Event::WindowFocused(false)=>{self.drag=None;self.diagram.marquee=None;self.diagram.note_drag=None;self.diagram.bend_drag=None;}
                                _=>{}
                                    }
                                }
                    }else{self.drag=None;}
                    let selected_for_preview=self.diagram.selected.clone();
                    let position=|id,fallback:Position|{
                        if !selected_for_preview.contains(&id){return fallback;}
                        if let Some(drag)=self.drag&&let Some(preview)=drag.preview{return canvas_ui::translated(fallback,egui::vec2((i64::from(preview.x)-i64::from(drag.origin.x)) as f32,(i64::from(preview.y)-i64::from(drag.origin.y)) as f32));}
                        if let Some((_,delta))=&group_move{return canvas_ui::translated(fallback,*delta);}
                        move_to.filter(|(node,_)|*node==id).map_or(fallback,|(_,p)|p)
                    };
                    // Keep grid anchored to world coordinates at every zoom.
                    let mut step = (22.0 * scale).max(1.0);
                    while step < 15.0 { step *= 2.0; }
                    while step > 48.0 { step /= 2.0; }
                    let origin = camera.origin(rect);
                    let grid_start = clipped.min + egui::vec2(
                        (origin.x - clipped.min.x).rem_euclid(step),
                        (origin.y - clipped.min.y).rem_euclid(step),
                    );
                    for row in 0..=(clipped.height() / step) as usize {
                        for col in 0..=(clipped.width() / step) as usize {
                            painter.circle_filled(
                                grid_start + egui::vec2(col as f32 * step, row as f32 * step),
                                0.8, grid.gamma_multiply(0.55),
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
                    let pointer = ui.input(|input| input.pointer.hover_pos()).filter(|p| {
                        clipped.contains(*p)
                            && ui.ctx().layer_id_at(*p).is_some_and(|layer| {
                                // A previous cable tooltip can lie over its neighboring
                                // lane for one frame. It must not steal that lane's hover.
                                layer == ui.layer_id() || layer.order == egui::Order::Tooltip
                            })
                    });
                    let over_device = pointer.is_some_and(|p| {
                        self.workspace.topology.nodes().any(|(id, node)| {
                            canvas_ui::node_hit_rect(
                                egui::Rect::from_min_size(
                                    to_screen(position(id, node.position)),
                                    tile_size,
                                ),
                                scale,
                            )
                            .contains(p)
                        })
                    });
                    // Wi-Fi associations are live radio relationships, not
                    // physical cables. They don't participate in cable hit-testing,
                    // bends, saved topology or port occupancy.
                    let radio_color = if ui.visuals().dark_mode { Color32::from_rgb(89, 200, 220) } else { Color32::from_rgb(24, 115, 145) };
                    for (client, ap) in canvas_ui::radio_links(&self.workspace.topology, &self.workspace.wireless) {
                        if let (Some(a), Some(b)) = (self.workspace.topology.node(client), self.workspace.topology.node(ap)) {
                            let offset = tile_size * 0.5 - egui::vec2(0.0, 9.0 * scale);
                            let from = to_screen(position(client, a.position)) + offset;
                            let to = to_screen(position(ap, b.position)) + offset;
                            canvas_ui::dashed_cable(&painter, clipped, from, to, Stroke::new(1.7_f32, radio_color));
                            let midpoint = from.lerp(to, 0.52);
                            if scale >= 0.65 && from.distance(to) > 85.0 && clipped.contains(midpoint) {
                                painter.text(midpoint - egui::vec2(0.0, 10.0), Align2::CENTER_CENTER, "Wi-Fi", FontId::proportional(11.0), radio_color);
                            }
                        }
                    }
                    let lanes = canvas_ui::cable_lanes(&self.workspace.topology);
                    let link_paths: BTreeMap<_, _> = self.workspace.topology.links()
                        .filter_map(|(id, link)| {
                            let [a, b] = link.ends;
                            let from = self.workspace.topology.node(a.node)?;
                            let to = self.workspace.topology.node(b.node)?;
                            let offset = tile_size * 0.5 - egui::vec2(0.0, 9.0 * scale);
                            let a_point = to_screen(position(a.node, from.position)) + offset;
                            let b_point = to_screen(position(b.node, to.position)) + offset;
                            let bend=self.diagram.bend_drag.filter(|drag|drag.id==id).map(|drag|drag.preview).or(self.workspace.topology.cable_bend(id)).map(|p|{
                                let p=if self.diagram.selected.contains(&a.node)&&self.diagram.selected.contains(&b.node){
                                    let moved=position(a.node,from.position);
                                    canvas_ui::translated(p,egui::vec2((i64::from(moved.x)-i64::from(from.position.x)) as f32,(i64::from(moved.y)-i64::from(from.position.y)) as f32))
                                }else{p};to_screen(p)
                            });
                            Some((id, canvas_ui::CablePath::bent(a_point,b_point,bend,lanes[&id],scale)))
                        }).collect();
                    let hovered_link = if navigation || over_device || self.cable_tool.active() || self.placement_tool.is_some() || self.diagram.note_mode || self.diagram.note_drag.is_some() || self.diagram.bend_drag.is_some() || pointer.is_some_and(|p|note_rects.values().any(|rect|rect.contains(p))) {
                        None
                    } else {
                        pointer.and_then(|p| canvas_ui::hovered_cable(&link_paths, p))
                    };
                    let mut labels = Vec::new();
                    for (id, link) in self.workspace.topology.links() {
                        let [a_end, b_end] = link.ends;
                        let Some(&path) = link_paths.get(&id) else {
                            continue;
                        };
                        let state=self.workspace.topology.connected_state(link,a_end);
                        let up=state==Some(netlab_topology::LinkState::Up);
                        let selected=self.selected_cable==Some(id);
                        let hovering=hovered_link==Some(id);
                        let health=[canvas_ui::endpoint_health(&self.workspace.topology,link,a_end),canvas_ui::endpoint_health(&self.workspace.topology,link,b_end)];
                        let mut statuses=health.map(|healthy|if healthy{canvas_ui::ACTIVE_COLOR}else{canvas_ui::INACTIVE_COLOR});
                        let mut colors=if health==[true,true]{[canvas_ui::medium_color(link.medium);2]}else{statuses};
                        let connecting=self.diagram.connecting(id,now);
                        if let Some(progress)=connecting{
                            let fade=((progress-0.58)/0.42).clamp(0.0,1.0);
                            let pulse=canvas_ui::mix_color(canvas_ui::CONNECTING_COLOR,Color32::from_rgb(255,218,139),(progress*std::f32::consts::TAU*3.0).sin().abs()*0.45);
                            colors=colors.map(|color|canvas_ui::mix_color(pulse,color,fade));
                            statuses=statuses.map(|color|canvas_ui::mix_color(pulse,color,fade));
                            ui.ctx().request_repaint();
                            }
                        let span=path.length();
                        let thickness=if selected||hovering{3.5}else{2.0};
                        if !up&&colors[0]==colors[1]&&connecting.is_none(){
                            for [a,b] in path.segments(){canvas_ui::dashed_cable(&painter,clipped,a,b,Stroke::new(thickness,colors[0]));}
                        }else{canvas_ui::draw_status_path(&painter,path,thickness,colors);}
                        let inset=(span*0.30).min((40.0*scale).max(27.0));
                        let a_edge=path.at(inset);
                        let b_edge=path.at(span-inset);
                        for (point,status) in [a_edge,b_edge].into_iter().zip(statuses){
                            painter.circle_filled(point,4.0,scene);painter.circle_filled(point,2.8,status);
                        }
                        if advanced&&selected{
                            let handle=self.diagram.bend_drag.filter(|drag|drag.id==id).map(|drag|to_screen(drag.preview)).or(self.workspace.topology.cable_bend(id).map(to_screen)).unwrap_or_else(||path.at(span*0.5));
                            painter.circle_filled(handle,7.0,scene);painter.circle_stroke(handle,7.0,Stroke::new(1.7_f32,ui.visuals().text_color()));painter.circle_filled(handle,2.5,ui.visuals().text_color());
                        }
                        // Show only the hovered cable's endpoint badges, or the
                        // selected cable when idle; adjacent lanes remain unobscured.
                        if hovering || (selected && hovered_link.is_none()) {
                            let along = (span * 0.34).max(inset).min(span * 0.44);
                            let captions = [
                                canvas_ui::link_caption(&self.workspace.topology, a_end),
                                canvas_ui::link_caption(&self.workspace.topology, b_end),
                            ];
                            let sizes = captions.each_ref().map(|caption|canvas_ui::endpoint_label_extent(
                                &painter,caption,ui.visuals().text_color()));
                            for ((anchor,position),caption) in path.endpoint_badges(along,sizes).into_iter().zip(captions) {
                                labels.push((anchor,position,caption));
                            }
                            if let (Some(a), Some(b)) = (
                                self.workspace.topology.node(a_end.node),
                                self.workspace.topology.node(b_end.node),
                            ) {
                                let a_name =
                                    a.port(a_end.port).map_or("?", |port| port.name);
                                let b_name =
                                    b.port(b_end.port).map_or("?", |port| port.name);
                                if hovering {
                                    ui.ctx()
                                        .set_cursor_icon(egui::CursorIcon::PointingHand);
                                    let description = format!(
                                        "{} · {:?} · {}\n{} : {}  <->  {} : {}",
                                        tr(Text::Cable),
                                        link.medium,
                                        state.map_or("?", |s| tr(link_state_label(s))),
                                        a.name,
                                        a_name,
                                        b.name,
                                        b_name
                                    );
                                    egui::Tooltip::always_open(
                                        ui.ctx().clone(),
                                        ui.layer_id(),
                                        ui.id().with(("wire-info", id.get())),
                                        egui::PopupAnchor::Pointer,
                                    )
                                    .show(
                                        |ui| {
                                            ui.label(description);
                                        },
                                    );
                                }
                            }
                        }
                    }
                    if let Some(id) = hovered_link
                        && self.pending_file.is_none()
                        && ui.input(|i| i.pointer.primary_clicked())
                    {
                        self.selected_cable = Some(id);
                        self.diagram.selected.clear();
                        self.workspace.selected = None;
                    }
                    if let (Some(cable), Some(source), Some(pointer)) =
                        (self.cable_tool.cable, self.cable_tool.source_node(), pointer)
                        && let Some(node) = self.workspace.topology.node(source)
                    {
                        let start = to_screen(position(source, node.position))
                            + tile_size * 0.5
                            - egui::vec2(0.0, 9.0 * scale);
                        painter.line_segment(
                            [start, pointer],
                            Stroke::new(2.0_f32, cable.color()),
                        );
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
                            canvas_ui::node_hit_rect(card, scale),
                            ui.id().with(("device", id.get())),
                            Sense::click_and_drag(),
                        );
                        if navigation || self.placement_tool.is_some() || self.diagram.note_mode || self.diagram.note_drag.is_some() || self.diagram.bend_drag.is_some() {
                            // Navigation/placement does not select or move devices, even over their icon.
                        } else if self.cable_tool.active() {
                            if tile.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
                            }
                            if tile.clicked() && !self.cable_tool.picking() {
                                self.cable_tool.open_picker(
                                    id,
                                    tile.interact_pointer_pos().unwrap_or(card.center()),
                                    repeat_click || self.repeat_tool,
                                );
                            }
                        } else {
                            if tile.double_clicked() {
                                self.device_windows.insert(id);
                                self.focus_device_window = Some(id);
                            }
                        }
                        let focused = self.workspace.selected == Some(id) || self.diagram.selected.contains(&id)
                            || self.cable_tool.source_node() == Some(id);
                        if focused || (!navigation && tile.hovered()) {
                            painter.rect(
                                canvas_ui::node_hit_rect(card, scale),
                                5,
                                ui.visuals().widgets.hovered.bg_fill.gamma_multiply(0.55),
                                Stroke::new(
                                    if focused { 1.5_f32 } else { 0.8 },
                                    kind.color(),
                                ),
                                egui::StrokeKind::Inside,
                            );
                        }
                        canvas_ui::device_glyph(
                            &painter,
                            canvas_ui::node_icon_rect(card, scale),
                            kind,
                            node.model,
                            kind.color(),
                            self.dark,
                        );
                        let font_size = (12.0 * scale).max(8.0);
                        let baseline = (font_size * 0.62 + 2.0).max(8.0 * scale);
                        painter.with_clip_rect(card.shrink(1.0)).text(
                            card.center_bottom() - egui::vec2(0.0, baseline),
                            Align2::CENTER_CENTER,
                            &node.name,
                            FontId::proportional(font_size),
                            ui.visuals().text_color(),
                        );
                        if !navigation && !self.cable_tool.active() && self.placement_tool.is_none() {
                            tile.on_hover_ui(|ui|canvas_ui::device_hover(ui,&self.workspace,id,self.locale));
                        }
                    }
                    for (id,note) in self.workspace.topology.notes(){
                        let position=self.diagram.note_drag.as_ref().filter(|drag|drag.id==id).map_or(note.position,|drag|drag.preview);
                        let color=ui.visuals().text_color();
                        let (card,galley)=canvas_ui::note_card(&painter,to_screen(position),scale,&note.text,color);
                        if !card.intersects(clipped){continue;}
                        let fill=if ui.visuals().dark_mode{Color32::from_rgb(52,47,37)}else{Color32::from_rgb(255,249,224)};
                        painter.rect(card,4.0,fill,Stroke::new(1.0_f32,canvas_ui::CONNECTING_COLOR.gamma_multiply(0.85)),egui::StrokeKind::Inside);
                        painter.galley(card.min+egui::Vec2::splat((9.0*scale).max(4.0)),galley,color);
                        let hit=ui.interact(card,ui.id().with(("note",id.get())),Sense::click_and_drag());
                        if hit.double_clicked()&&!self.cable_tool.active()&&self.placement_tool.is_none()&&!self.diagram.note_mode{
                            self.diagram.note_editor=Some(canvas_ui::NoteEditor{id:Some(id),position:note.position,text:note.text.clone(),failed:false});
                        }
                        hit.on_hover_text(services::label(self.locale,"Drag to move · Double-click to edit","Перетащите · Двойной щелчок — правка"));
                    }
                    if let Some(marquee)=self.diagram.marquee{
                        painter.rect(egui::Rect::from_two_pos(marquee.start,marquee.end),0.0,Color32::from_rgba_unmultiplied(55,145,220,35),Stroke::new(1.1_f32,Color32::from_rgb(75,153,220)),egui::StrokeKind::Inside);
                    }
                    if self.diagram.note_mode&&let Some(point)=pointer&&!over_device{
                        ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
                        if ui.input(|i|i.pointer.primary_clicked())&&!navigation{
                            let world=camera.world_at(rect,point);
                            self.diagram.note_editor=Some(canvas_ui::NoteEditor{id:None,position:Position{x:world.x.round() as i32,y:world.y.round() as i32},text:String::new(),failed:false});
                            self.diagram.note_mode=false;
                        }
                    }
                    if let Some(tool) = self.placement_tool
                        && !navigation && self.pending_file.is_none()
                        && let Some(pointer) = pointer
                        && clipped.contains(pointer)
                        && ui.ctx().layer_id_at(pointer) == Some(ui.layer_id())
                    {
                        let position = canvas_ui::Placement::position(camera, rect, pointer);
                        let card = egui::Rect::from_min_size(to_screen(position), tile_size);
                        ui.ctx().set_cursor_icon(egui::CursorIcon::Crosshair);
                        canvas_ui::device_glyph(&painter, canvas_ui::node_icon_rect(card, scale), tool.kind, tool.model, tool.kind.color().gamma_multiply(0.65), ui.visuals().dark_mode);
                        if ui.input(|input| input.pointer.primary_clicked()) && !over_device {
                            place_at = Some((position, repeat_click || self.repeat_tool));
                        }
                    }
                    for (anchor, position, caption) in labels {
                        painter.line_segment([anchor,position],Stroke::new(1.0_f32,ui.visuals().text_color().gamma_multiply(0.5)));
                        canvas_ui::endpoint_label(
                            &painter,
                            position,
                            &caption,
                            ui.visuals().text_color(),
                            ui.visuals().window_fill,
                        );
                    }
                });
        });
        if let Some((selected, delta)) = group_move {
            let previous = self.workspace.topology.clone();
            let positions: Vec<_> = selected
                .iter()
                .filter_map(|&node| {
                    Some((
                        node,
                        canvas_ui::translated(previous.node(node)?.position, delta),
                    ))
                })
                .collect();
            for (node, position) in positions {
                let _ = self
                    .workspace
                    .topology
                    .apply(Change::Move { node, position });
            }
            for (link, cable) in previous.links() {
                if cable.ends.iter().all(|end| selected.contains(&end.node))
                    && let Some(bend) = previous.cable_bend(link)
                {
                    let _ = self.workspace.topology.apply(Change::SetCableBend {
                        link,
                        bend: Some(canvas_ui::translated(bend, delta)),
                    });
                }
            }
            self.workspace.record_if_changed(previous);
        }
        if let Some(command) = note_change {
            self.workspace.change(command);
        }
        if let Some((link, bend)) = bend_change {
            self.workspace.change(Change::SetCableBend { link, bend });
        }
        self.diagram
            .show_note_editor(ctx, &mut self.workspace, self.locale);
        if let Some((position, repeat)) = place_at
            && let Some(tool) = self.placement_tool
        {
            self.selected_cable = None;
            self.diagram.note_mode = false;
            self.diagram.selected.clear();
            self.notice = (!tool.place(
                &mut self.workspace,
                position,
                repeat,
                &mut self.placement_tool,
            ))
            .then_some(Text::QueueError);
        }
        if let Some(link) = self.cable_tool.show_picker(
            ctx,
            &mut self.workspace,
            self.locale,
            repeat_click || self.repeat_tool,
        ) {
            self.selected_cable = Some(link);
            self.diagram.selected.clear();
            self.workspace.selected = None;
            ctx.request_repaint();
            self.notice = None;
        }
        if self.placement_tool.is_none() && !self.cable_tool.active() {
            self.repeat_tool = false;
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn open_dialog() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("NetLab / Packet Tracer", &["cnl", "pkt", "pka", "pkz"])
        .pick_file()
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn open_dialog() -> Option<PathBuf> {
    None
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn save_dialog() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("CardBoard NetLab", &["cnl"])
        .set_file_name("project.cnl")
        .save_file()
}
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn save_dialog() -> Option<PathBuf> {
    None
}

fn copper_effects_editor(
    ui: &mut egui::Ui,
    locale: Locale,
    id: LinkId,
    applied: LinkEffects,
    draft: &mut LinkEffects,
) -> Option<LinkEffects> {
    let tr = |key| locale.get(key);
    let title = tr(if applied.is_disabled() {
        Text::CableEffects
    } else {
        Text::CableEffectsActive
    });
    egui::CollapsingHeader::new(title)
        .id_salt(("copper-effects", id.get()))
        .show(ui, |ui| {
            egui::Grid::new(("copper-effects-fields", id.get())).show(ui, |ui| {
                ui.label(tr(Text::CableDelay));
                ui.add(egui::DragValue::new(&mut draft.delay_ms).range(0..=10_000));
                ui.end_row();
                ui.label(tr(Text::CableLoss));
                ui.add(egui::DragValue::new(&mut draft.loss_per_mille).range(0..=1_000));
                ui.end_row();
                if draft.loss_per_mille == 0 {
                    draft.seed = 0;
                } else {
                    ui.label(tr(Text::CableLossSeed));
                    ui.add(egui::DragValue::new(&mut draft.seed).range(0..=u32::MAX));
                    ui.end_row();
                }
            });
            let mut rate = draft.rate_kbps.is_some();
            if ui.checkbox(&mut rate, tr(Text::CableRateCap)).changed() {
                draft.rate_kbps = rate.then_some(1_000);
            }
            if let Some(rate) = &mut draft.rate_kbps {
                ui.add(egui::DragValue::new(rate).range(1..=1_000_000));
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !draft.is_disabled(),
                        egui::Button::new(tr(Text::CableReset)),
                    )
                    .clicked()
                {
                    *draft = LinkEffects::default();
                }
                ui.add_enabled(*draft != applied, egui::Button::new(tr(Text::ConfigApply)))
                    .clicked()
                    .then_some(*draft)
            })
            .inner
        })
        .body_returned
        .flatten()
}

fn port_label(
    _canonical: bool,
    _port: u16,
    descriptor: &netlab_topology::PortDescriptor,
) -> String {
    descriptor.name.into()
}

fn copper_settings_editor(
    ui: &mut egui::Ui,
    locale: Locale,
    mut config: netlab_topology::CopperSettings,
    speed_limit: u16,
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
                if speed <= speed_limit && (speed != 1000 || config.duplex != Duplex::Half) {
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

/// Legacy classful defaults apply only when the user omitted a mask.
/// Never use them for computed routes or replace a supplied CIDR prefix.
fn classful_prefix(address: std::net::Ipv4Addr) -> Option<u8> {
    match address.octets()[0] {
        1..=126 => Some(8),
        128..=191 => Some(16),
        192..=223 => Some(24),
        _ => None,
    }
}

fn autofill_ipv4_prefix(input: &mut String) {
    if !input.contains('/')
        && let Ok(Some(ip)) = parse_ipv4(input)
    {
        *input = format_ipv4(Some(ip));
    }
}

fn parse_ipv4(input: &str) -> Result<Option<netlab_topology::HostIpv4>, ()> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    let (address, prefix) = input
        .split_once('/')
        .map_or((input, None), |(address, prefix)| (address, Some(prefix)));
    let address = address.trim().parse().map_err(|_| ())?;
    let prefix = match prefix {
        Some(prefix) if !prefix.contains('/') => router_config_ui::parse_mask(prefix).ok_or(())?,
        Some(_) => return Err(()),
        None => classful_prefix(address).ok_or(())?,
    };
    netlab_topology::HostIpv4::new(address, prefix)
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
    let (source_ip, target_ip) = headers.addresses();
    if let (Some(kind), Some((source_mac, target_mac))) = (headers.ethernet_type(), headers.macs())
    {
        ui.monospace(format!(
            "Ethernet II 0x{kind:04X} · {} → {}",
            mac(source_mac),
            mac(target_mac),
        ));
    }
    if headers.is_serial() {
        ui.monospace(locale.get(Text::PduSerialIpv4));
    }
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
        Action::NatTranslated { at, translation } => {
            use netlab_packet_core::observations::NatDirection;
            let field = match translation.direction {
                NatDirection::Outbound => Text::TraceNatSource,
                NatDirection::Inbound => Text::TraceNatDestination,
            };
            let address = |socket: netlab_packet_core::nat::Socket| {
                format!("{}:{}", socket.address, socket.port)
            };
            format!(
                "NAT · {} · {} → {} · {}",
                tr(field),
                address(translation.before),
                address(translation.after),
                location(at)
            )
        }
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
            let reason = match reason {
                netlab_packet_core::Drop::AclDenied { direction, rule } => {
                    let direction = tr(match direction {
                        netlab_topology::acl::Direction::In => Text::TraceAclInbound,
                        netlab_topology::acl::Direction::Out => Text::TraceAclOutbound,
                    });
                    let rule = match rule {
                        Some(n) => format!("{} {n}", tr(Text::TraceAclRule)),
                        None => tr(Text::TraceAclImplicitDeny).into(),
                    };
                    format!("{} ({direction}, {rule})", tr(Text::TraceAclDenied))
                }
                netlab_packet_core::Drop::NoEchoReply => tr(Text::TraceNoEchoReply).into(),
                netlab_packet_core::Drop::LinkLoss => tr(Text::TraceLinkLoss).into(),
                netlab_packet_core::Drop::NatUnavailable => tr(Text::TraceNatUnavailable).into(),
                netlab_packet_core::Drop::FirewallDenied => tr(Text::TraceFirewallDenied).into(),
                netlab_packet_core::Drop::DhcpUntrustedServerPort => {
                    tr(Text::TraceDhcpUntrustedServerPort).into()
                }
                netlab_packet_core::Drop::DhcpArpBindingMismatch => {
                    tr(Text::TraceDhcpArpBindingMismatch).into()
                }
                netlab_packet_core::Drop::SpanningTreeBlocked => {
                    tr(Text::TraceSpanningTreeBlocked).into()
                }
                netlab_packet_core::Drop::AggregationBlocked => {
                    tr(Text::TraceAggregationBlocked).into()
                }
                netlab_packet_core::Drop::SerialNeedsClock => tr(Text::OperSerialClock).into(),
                netlab_packet_core::Drop::SerialNextHop => tr(Text::TraceSerialNextHop).into(),
                other => format!("{other:?}"),
            };
            format!("{} · {reason} · {}", tr(Text::TraceDropped), location(at))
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

fn archive_completed_pdu(
    current: &mut Option<netlab_packet_core::EchoSession>,
    completed: &mut Option<netlab_packet_core::EchoSession>,
) {
    if let Some(session) = current.take().filter(|session| session.is_complete()) {
        *completed = Some(session);
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if let Some(frames) = &mut self.smoke_frames {
            if *frames == 0 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                *frames -= 1;
                ctx.request_repaint();
            }
        }
        self.prepare_schematic_input(ctx);
        if self.workspace.dirty
            && !self.allow_close
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.pending_open = None;
            self.pending_file = Some(FileAction::Quit);
        }

        if !device_panels::owns_keyboard(ctx, &self.device_windows) {
            if ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, Key::S)) {
                self.save(false);
            }
            if self.pending_file.is_none()
                && ctx.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, Key::F))
            {
                self.topology_search.toggle();
            }
            if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::F6)) {
                self.step();
            }
        }
        if self.workspace.tick_phone_boot() {
            ctx.request_repaint();
        }
        if self.workspace.poll_rip_clock(Instant::now()) {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
        self.workspace.ripng.poll(self.workspace.revision);
        self.workspace.ospf.poll(self.workspace.revision);
        self.workspace.eigrp.poll(self.workspace.revision);
        self.workspace.hsrp.poll(self.workspace.revision);
        self.workspace
            .dhcpv6_leases
            .poll(self.workspace.revision, &mut self.workspace.ipv6_host);
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Image::new((self.brand.id(), egui::vec2(120.0, 36.0)))
                        .alt_text("CardBoard NetLab"),
                );
                ui.separator();
                ui.menu_button(self.locale.get(Text::File), |ui| {
                    if ui.button(self.locale.get(Text::New)).clicked() {
                        ui.close();
                        self.file_action(FileAction::New);
                    }
                    if ui.button(self.locale.get(Text::Open)).clicked() {
                        ui.close();
                        if let Some(path) = open_dialog() {
                            self.queue_open(path);
                        }
                    }
                    if ui
                        .button(services::label(
                            self.locale,
                            "Check file compatibility…",
                            "Проверить совместимость файла…",
                        ))
                        .clicked()
                    {
                        ui.close();
                        if let Some(path) = open_dialog() {
                            self.file_compatibility = Some(file_compat::inspect(&path));
                        }
                    }
                    if self.recovery.has_candidate()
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
                    if ui
                        .add_enabled(
                            self.workspace.topology.nodes().next().is_some(),
                            egui::Button::new(services::label(
                                self.locale,
                                "Save as Packet Tracer (.pkt, experimental)…",
                                "Сохранить как Packet Tracer (.pkt, эксперимент)…",
                            )),
                        )
                        .clicked()
                    {
                        ui.close();
                        self.native_pkt_status = None;
                        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                        self.native_pkt_path.clear();
                        self.native_pkt_export = Some(netlab_project_format::native_pkt::preview(
                            &self.workspace.topology,
                        ));
                    }
                    if ui
                        .add_enabled(
                            self.workspace.topology.nodes().next().is_some(),
                            egui::Button::new(services::label(
                                self.locale,
                                "Export for Packet Tracer (experimental)…",
                                "Экспорт для Packet Tracer (эксперимент)…",
                            )),
                        )
                        .clicked()
                    {
                        ui.close();
                        self.packet_tracer_export =
                            Some(netlab_project_format::packet_tracer::script_preview(
                                &self.workspace.topology,
                            ));
                    }
                    #[cfg(any(target_os = "macos", target_os = "windows"))]
                    if ui
                        .add_enabled(
                            (self.workspace.topology.nodes().next().is_some()
                                || self.workspace.topology.notes().next().is_some())
                                && self.pending_file.is_none(),
                            egui::Button::new(services::label(
                                self.locale,
                                "Export topology as SVG…",
                                "Экспорт схемы в SVG…",
                            )),
                        )
                        .clicked()
                    {
                        ui.close();
                        if let Some(path) = svg_export::choose_path() {
                            self.notice =
                                Some(match svg_export::save(&self.workspace.topology, &path) {
                                    Ok(()) => Text::SvgExported,
                                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                        Text::SvgExportExists
                                    }
                                    Err(_) => Text::SvgExportFailed,
                                });
                        }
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
                ui.menu_button(services::label(self.locale, "View", "Вид"), |ui| {
                    self.workspace_view.menu(ui, self.locale);
                    if ui
                        .add_enabled(
                            self.pending_file.is_none(),
                            egui::Button::new(services::label(self.locale, "Present", "Показ")),
                        )
                        .clicked()
                    {
                        self.presentation.open();
                    }
                });
                if ui
                    .button(services::label(self.locale, "Settings", "Настройки"))
                    .clicked()
                {
                    self.appearance_settings.open();
                }
                self.device_panel_switcher(ui);
                ui.separator();
                if ui.button(self.locale.get(Text::EchoLab)).clicked() {
                    self.lab_open = true;
                }
                if self.workspace_view.mode().advanced()
                    && ui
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
                ui.separator();
                ui.weak(format!(
                    "{}{}",
                    self.path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|p| p.to_str())
                        .unwrap_or(services::label(
                            self.locale,
                            "Untitled project",
                            "Новый проект"
                        )),
                    if self.workspace.dirty { " *" } else { "" }
                ));
                if self.workspace_view.mode().advanced() {
                    ui.monospace(&self.backend);
                }
            });
            if let Some(notice) = self.notice {
                ui.label(self.locale.get(notice));
            }
        });
        let device_panel_area = ctx.available_rect();
        self.catalog(ctx);
        self.inspector(ctx);
        self.canvas(ctx);
        self.appearance_settings
            .show(ctx, &mut self.dark, &mut self.locale);
        self.ping_lab(ctx);
        self.presentation
            .show(ctx, &self.workspace.topology, self.locale);
        let locale = self.locale;
        if let Some(result) = &self.native_pkt_export {
            let mut shown = true;
            egui::Window::new(services::label(locale,"Standalone Packet Tracer export","Автономный экспорт Packet Tracer")).id(egui::Id::new("native-pkt-export")).open(&mut shown).collapsible(false).default_width(490.0).show(ctx,|ui| {
                ui.label(services::label(locale,"Creates a real PKT directly, without Cisco or an external process. Target: Packet Tracer 8.2.2. Experimental subset, not full compatibility.","Создаёт настоящий PKT напрямую, без Cisco и стороннего процесса. Целевая версия: Packet Tracer 8.2.2. Экспериментальное подмножество, не полная совместимость."));
                match result {
                    Ok(preview)=>{
                        ui.separator();
                        ui.label(format!("{}: {} B",services::label(locale,"File size","Размер файла"),preview.size()));
                        if !preview.warnings.is_empty(){ui.heading(services::label(locale,"Substitutions and limitations","Замены и ограничения"));egui::ScrollArea::vertical().max_height(210.0).show(ui,|ui|{for item in &preview.warnings {ui.label(item);}});}
                        ui.label(services::label(locale,"Existing files will never be overwritten.","Существующие файлы не будут перезаписаны."));
                        #[cfg(any(target_os = "macos", target_os = "windows"))]
                        let destination=if ui.button(services::label(locale,"Save .pkt…","Сохранить .pkt…")).clicked(){rfd::FileDialog::new().add_filter("Cisco Packet Tracer",&["pkt"]).set_file_name("project.pkt").save_file()}else{None};
                        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                        let destination={ui.label(services::label(locale,"Output file path","Путь к файлу"));ui.text_edit_singleline(&mut self.native_pkt_path);if ui.add_enabled(!self.native_pkt_path.trim().is_empty(),egui::Button::new(services::label(locale,"Save .pkt","Сохранить .pkt"))).clicked(){Some(PathBuf::from(self.native_pkt_path.trim()))}else{None}};
                        if let Some(path)=destination {let path=if path.extension().is_none(){path.with_extension("pkt")}else{path};self.native_pkt_status=Some(match preview.save(&path){Ok(())=>format!("{}: {}",services::label(locale,"Saved","Сохранено"),path.display()),Err(reason)=>format!("{}: {reason}",services::label(locale,"Export failed","Ошибка экспорта"))});}
                    }
                    Err(reason)=>{ui.heading(services::label(locale,"Export blocked to prevent data loss","Экспорт заблокирован, чтобы не потерять данные"));ui.label(reason);}
                }
                if let Some(status)=&self.native_pkt_status{ui.separator();ui.label(status);}
            });
            if !shown {
                self.native_pkt_export = None;
                self.native_pkt_status = None;
            }
        }
        if let Some(result) = &self.packet_tracer_export {
            let mut shown = true;
            egui::Window::new(services::label(locale, "Packet Tracer bridge", "Мост Packet Tracer"))
                .id(egui::Id::new("packet-tracer-export"))
                .collapsible(false).default_width(480.0).open(&mut shown)
                .show(ctx, |ui| match result {
                    Ok(script) => {
                        ui.heading(services::label(locale, "Experimental export via Cisco", "Экспериментальный экспорт через Cisco"));
                        ui.label(services::label(locale,
                            "Packet Tracer 8.2.2 must be open. The script constructs a new blank Cisco document. It does not write a fake PKT. Features not represented by the bridge are refused.",
                            "Нужен открытый Packet Tracer 8.2.2. Скрипт создаёт новую пустую схему Cisco. Не подменяет формат PKT. Неподдерживаемые настройки блокируются."));
                        ui.label(services::label(locale,
                            "1. Open a new blank document in Cisco. 2. Open your manually started PT Script Module (Application, Change User Interface, Get/Change Network Info, Miscellaneous UI). 3. In Debug paste the copied expression and press Enter. 4. Check the result; use File → Save As → .pkt only if import succeeded.",
                            "1. Откройте пустой документ Cisco. 2. Запустите свой PT Script Module вручную (Application, Change User Interface, Get/Change Network Info, Miscellaneous UI). 3. В Debug вставьте скопированное выражение и нажмите Enter. 4. Проверьте результат; только при успешном импорте: File → Save As → .pkt."));
                        if ui.button(services::label(locale,"Copy import expression","Скопировать выражение импорта")).clicked(){ctx.copy_text(script.expression.clone());}
                        for warning in &script.warnings { ui.label(warning); }
                        ui.label(services::label(locale,"Model, port and speed substitutions are listed in the import result. Full compatibility is not yet verified.","Замены моделей, портов и скоростей указаны в результате импорта. Полная совместимость пока не подтверждена."));
                    }
                    Err(reason) => {
                        ui.heading(services::label(locale,"Export blocked to prevent data loss","Экспорт заблокирован, чтобы не терять данные"));
                        ui.label(reason);
                    }
                });
            if !shown {
                self.packet_tracer_export = None;
            }
        }
        if let Some(assessment) = self.file_compatibility {
            let (title, detail) = assessment.describe(locale);
            let mut shown = true;
            egui::Window::new(services::label(
                locale,
                "File compatibility",
                "Совместимость файла",
            ))
            .id(egui::Id::new("file-compatibility-report"))
            .collapsible(false)
            .resizable(false)
            .default_width(345.0)
            .open(&mut shown)
            .show(ctx, |ui| {
                ui.heading(title);
                ui.label(detail);
            });
            if !shown {
                self.file_compatibility = None;
            }
        }
        if let Some(action) = self.pending_file {
            egui::Window::new(locale.get(Text::Unsaved))
                .id(egui::Id::new("discard-project"))
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    if self.workspace.has_only_unsaved_id_counters() {
                        ui.label(locale.get(Text::UnsavedIdsOnly));
                    }
                    if ui.button(locale.get(Text::Keep)).clicked() {
                        self.cancel_file_action();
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
        self.workspace.update_lease_dirty();
        if self.recovery.tick_with_leases(
            ctx,
            self.workspace.dirty && !self.allow_close,
            &self.workspace.topology,
            &self.workspace.lease_hints(),
        ) {
            self.notice = Some(Text::RecoveryFailed);
        }
        if self.allow_close && !self.recovery.busy() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.show_device_panels(ctx, device_panel_area);
    }
}

impl Desktop {
    fn open_device_panel(&mut self, id: NodeId) {
        if self.workspace.topology.node(id).is_some() {
            self.device_windows.insert(id);
            self.focus_device_window = Some(id);
        }
    }

    fn close_device_panel(&mut self, id: NodeId) {
        self.device_windows.remove(&id);
        if self.focus_device_window == Some(id) {
            self.focus_device_window = None;
        }
        if let Some(computer) = self.computers.get_mut(&id) {
            computer.cancel_transfers();
        }
    }

    fn device_panel_switcher(&mut self, ui: &mut egui::Ui) {
        let tr = |a, b| services::label(self.locale, a, b);
        self.device_windows
            .retain(|id| self.workspace.topology.node(*id).is_some());
        if self.device_windows.is_empty() {
            return;
        }
        let mut focus = None;
        let mut close = None;
        let mut close_all = false;
        ui.menu_button(
            format!(
                "{} ({})",
                tr("Device panels", "Окна устройств"),
                self.device_windows.len()
            ),
            |ui| {
                ui.label(tr(
                    "Bring a device panel to front",
                    "Вывести окно устройства на передний план",
                ));
                egui::ScrollArea::vertical()
                    .max_height(280.0)
                    .show(ui, |ui| {
                        for &id in &self.device_windows {
                            let Some(node) = self.workspace.topology.node(id) else {
                                continue;
                            };
                            ui.horizontal(|ui| {
                                if ui
                                    .button(format!("{} · #{}", node.name, id.get()))
                                    .clicked()
                                {
                                    focus = Some(id);
                                    ui.close();
                                }
                                if ui
                                    .small_button("×")
                                    .on_hover_text(tr("Close panel", "Закрыть окно"))
                                    .clicked()
                                {
                                    close = Some(id);
                                }
                            });
                        }
                    });
                ui.separator();
                if ui
                    .button(tr("Close all panels", "Закрыть все окна"))
                    .clicked()
                {
                    close_all = true;
                    ui.close();
                }
            },
        );
        if close_all {
            for id in std::mem::take(&mut self.device_windows) {
                self.close_device_panel(id);
            }
        } else if let Some(id) = close {
            self.close_device_panel(id);
        } else if let Some(id) = focus {
            self.open_device_panel(id);
        }
    }

    fn show_device_panels(&mut self, ctx: &Context, panel_area: egui::Rect) {
        let locale = self.locale;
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
        self.voip_editors
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let voip_editors = &mut self.voip_editors;
        self.router_configs
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let router_configs = &mut self.router_configs;
        self.management_editors
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let management_editors = &mut self.management_editors;
        self.tree_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let tree_drafts = &mut self.tree_drafts;
        self.aggregation_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let aggregation_drafts = &mut self.aggregation_drafts;
        self.discovery_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let discovery_drafts = &mut self.discovery_drafts;
        self.port_security_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let port_security_drafts = &mut self.port_security_drafts;
        self.dhcp_snooping_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let dhcp_snooping_drafts = &mut self.dhcp_snooping_drafts;
        self.subinterface_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let subinterface_drafts = &mut self.subinterface_drafts;
        self.wireless_editors
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let wireless_editors = &mut self.wireless_editors;
        self.svi_drafts
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let svi_drafts = &mut self.svi_drafts;
        let discovery_monitor = &mut self.discovery_monitor;
        discovery_monitor.poll(workspace.revision);
        let tree_monitor = &mut self.tree_monitor;
        tree_monitor.poll(workspace.revision);
        let aggregation_monitor = &mut self.aggregation_monitor;
        aggregation_monitor.poll(workspace.revision);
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
        self.device_pages
            .retain(|id, _| workspace.topology.node(*id).is_some());
        let device_pages = &mut self.device_pages;
        let focus = self.focus_device_window.take();
        if focus.is_some() {
            ctx.memory_mut(|mem| {
                if let Some(previous) = mem.focused() {
                    mem.surrender_focus(previous);
                }
            });
        }
        let pdu_valid = self.pdu_revision == workspace.revision
            && self.pdu_wireless_revision == workspace.wireless.revision();
        let mut probe = self.pdu_session.as_mut().filter(|_| pdu_valid);
        let mut completed_probe = self.pdu_completed.as_mut().filter(|_| pdu_valid);
        let mut activation_drawn = false;
        let mut order: Vec<_> = self.device_windows.iter().copied().collect();
        // When an explicit activation is requested, render that terminal last.
        // Another newly opened/initializing terminal must not steal its focus.
        order.sort_by_key(|id| Some(*id) == focus);
        for id in order {
            let Some(node) = workspace.topology.node(id) else {
                self.device_windows.remove(&id);
                continue;
            };
            let name = node.name.clone();
            let supports_cli = matches!(node.profile, Profile::Router | Profile::Switch);
            let is_phone = node.model == Some(EquipmentModel::IpPhone);
            let is_ap = node.model == Some(EquipmentModel::WirelessAccessPoint);
            let is_pc = node.profile == Profile::Computer && !is_phone;
            let is_mobile = node.model.is_some_and(EquipmentModel::is_mobile_client);
            let is_router = node.profile == Profile::Router;
            let is_server = node.profile == Profile::Server;
            let is_switch = node.profile == Profile::Switch;
            let supports_svi = node.supports_management_svi();
            let page = device_pages
                .entry(id)
                .or_insert_with(|| DevicePage::new(node.profile, node.model));
            page.reconcile(node.profile, node.model);
            let focused = focus == Some(id);
            let mut shown = true;
            let mut close = false;
            let preferred = if is_router {
                egui::vec2(840.0, 660.0)
            } else if is_server || supports_cli || is_pc || is_phone || is_ap {
                egui::vec2(650.0, 500.0)
            } else {
                egui::vec2(420.0, 320.0)
            };
            let mut content = |ui: &mut egui::Ui| {
                // egui performs an invisible sizing pass the first time a
                // floating Window is created. Do not lose the activation
                // there: wait for a genuinely interactive content pass.
                if focused && !ui.is_sizing_pass() {
                    activation_drawn = true;
                    if let Some(terminal) = terminals.get_mut(&id) {
                        terminal.editor.refocus();
                    }
                    if let Some(computer) = computers.get_mut(&id) {
                        computer.refocus_terminal();
                    }
                }
                let tr = |en, ru| services::label(locale, en, ru);
                let mut mode = page.mode;
                let old_mode = mode;
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .corner_radius(5)
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.heading(&name).on_hover_text(format!(
                                "{} #{}",
                                locale.get(Text::Device),
                                id.get()
                            ));
                            let powered = workspace.topology.powered(id) == Some(true);
                            let color = if powered {
                                Color32::from_rgb(91, 182, 135)
                            } else {
                                ui.visuals().warn_fg_color
                            };
                            ui.colored_label(
                                color,
                                if powered {
                                    tr("On", "Вкл.")
                                } else {
                                    tr("Off", "Выкл.")
                                },
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    close |= ui.button(locale.get(Text::Close)).clicked();
                                },
                            );
                        });
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.selectable_value(&mut mode, 0, tr("Physical", "Оборудование"));
                            if supports_cli {
                                ui.selectable_value(&mut mode, 1, "CLI")
                                    .on_hover_text(locale.get(Text::DeviceTerminal));
                            } else if is_pc {
                                ui.selectable_value(&mut mode, 1, tr("Desktop", "Рабочий стол"));
                            } else if is_server {
                                ui.selectable_value(&mut mode, 1, tr("Services", "Службы"));
                            }
                            if supports_cli || is_pc || is_server || is_ap {
                                ui.selectable_value(&mut mode, 2, tr("Config", "Настройка"));
                            }
                            if supports_cli {
                                ui.selectable_value(&mut mode, 5, tr("Access", "Доступ"));
                            }
                            if !supports_cli {
                                ui.selectable_value(&mut mode, 4, "CLI")
                                    .on_hover_text(locale.get(Text::DeviceTerminal));
                            }
                            if is_router {
                                ui.selectable_value(
                                    &mut mode,
                                    3,
                                    tr("Voice / Wi-Fi", "Телефония / Wi-Fi"),
                                );
                            }
                        });
                    });
                if close {
                    return;
                }
                ui.add_space(7.0);
                page.mode = mode;
                if old_mode != mode {
                    if let Some(terminal) = terminals.get_mut(&id) {
                        terminal.editor.refocus();
                    }
                    if is_pc && mode != 1 {
                        computers.entry(id).or_default().cancel_transfers();
                    }
                }
                if mode == 0 {
                    if is_phone {
                        voip_editors
                            .entry(id)
                            .or_default()
                            .show_phone(ui, workspace, id, locale);
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            crate::physical_ui::show(ui, workspace, id, locale);
                        });
                    }
                    return;
                }
                if mode == 5 && supports_cli {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        management_editors
                            .entry(id)
                            .or_default()
                            .show(ui, workspace, id, locale);
                    });
                    return;
                }
                if mode == 4 && !supports_cli {
                    terminals.entry(id).or_default().local_prompt_ui(
                        ui,
                        workspace,
                        id,
                        locale,
                        probe.as_deref(),
                    );
                    return;
                }
                if is_ap {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        wireless_editors
                            .entry(id)
                            .or_default()
                            .show(ui, workspace, id, locale);
                    });
                    return;
                }
                if is_pc {
                    let computer = computers.entry(id).or_default();
                    if mode == 2 {
                        if is_mobile {
                            wireless_editors
                                .entry(id)
                                .or_default()
                                .show(ui, workspace, id, locale);
                            ui.separator();
                        }
                        computer.show_ip_tab(ui, workspace, id, locale);
                    } else {
                        computer.show(
                            ui,
                            workspace,
                            id,
                            locale,
                            probe.as_deref(),
                            voip_editors.entry(id).or_default(),
                            wireless_editors.entry(id).or_default(),
                        );
                    }
                    return;
                }
                if is_server {
                    let server = servers.entry(id).or_default();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if mode == 2 {
                            server.show_network(ui, workspace, id, locale);
                        } else {
                            server.show(ui, workspace, id, locale);
                        }
                    });
                    return;
                }
                if is_router && mode == 3 {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        router_configs
                            .entry(id)
                            .or_default()
                            .show_voice(ui, workspace, id, locale);
                        wireless_editors
                            .entry(id)
                            .or_default()
                            .show(ui, workspace, id, locale);
                    });
                    return;
                }
                if is_router && mode == 2 {
                    use router_config_ui::{Advanced, Page};
                    let cfg = router_configs.entry(id).or_default();
                    cfg.navigation(ui, workspace, id, locale);
                    ui.add_space(6.0);
                    if cfg.page == Page::Advanced {
                        cfg.advanced_navigation(ui, locale);
                        match cfg.advanced {
                            Advanced::Protocols => cfg.show(ui, workspace, id, locale),
                            Advanced::Subinterfaces => {
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    subinterface_drafts
                                        .entry(id)
                                        .or_default()
                                        .show(ui, workspace, id, locale);
                                });
                            }
                            Advanced::Discovery => {
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    discovery_drafts
                                        .entry(id)
                                        .or_default()
                                        .show(ui, workspace, id, locale);
                                    discovery_monitor.show(ui, workspace, id, locale);
                                });
                            }
                            Advanced::Files => terminals
                                .entry(id)
                                .or_default()
                                .configuration_ui(ui, workspace, id, locale),
                        }
                    } else {
                        cfg.show(ui, workspace, id, locale);
                    }
                    return;
                }
                if supports_cli && mode == 1 {
                    terminals.entry(id).or_default().local_prompt_ui(
                        ui,
                        workspace,
                        id,
                        locale,
                        probe.as_deref(),
                    );
                    return;
                }
                if supports_cli {
                    let terminal = terminals.entry(id).or_default();
                    let discovery = discovery_drafts.entry(id).or_default();
                    let draft = is_switch.then(|| vlan_drafts.entry(id).or_default());
                    let tree = is_switch.then(|| tree_drafts.entry(id).or_default());
                    let mut aggregation =
                        is_switch.then(|| aggregation_drafts.entry(id).or_default());
                    let mut draft = draft;
                    let mut tree = tree;
                    let mut security =
                        is_switch.then(|| port_security_drafts.entry(id).or_default());
                    let mut subifs =
                        (!is_switch).then(|| subinterface_drafts.entry(id).or_default());
                    let mut svis = supports_svi.then(|| svi_drafts.entry(id).or_default());
                    let mut tab = if subifs.as_ref().is_some_and(|p| p.open)
                        || svis.as_ref().is_some_and(|p| p.open)
                    {
                        7
                    } else if security.as_ref().is_some_and(|p| p.open) {
                        6
                    } else if discovery.open {
                        5
                    } else if aggregation.as_ref().is_some_and(|panel| panel.open) {
                        4
                    } else if tree.as_ref().is_some_and(|tree| tree.open) {
                        3
                    } else if draft.as_ref().is_some_and(|draft| draft.open) {
                        2
                    } else {
                        1
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(&mut tab, 1, locale.get(Text::ConfigTab));
                        if is_switch {
                            ui.selectable_value(&mut tab, 2, locale.get(Text::VlanTab));
                            ui.selectable_value(&mut tab, 3, locale.get(Text::TreeTab));
                            ui.selectable_value(&mut tab, 4, locale.get(Text::AggTab));
                            ui.selectable_value(&mut tab, 6, locale.get(Text::PortSecTab));
                        }
                        if !is_switch || supports_svi {
                            ui.selectable_value(&mut tab, 7, locale.get(Text::SubifTab));
                        }
                        ui.selectable_value(&mut tab, 5, locale.get(Text::DiscoveryTab));
                    });
                    ui.separator();
                    terminal.config_open = tab == 1;
                    discovery.open = tab == 5;
                    if let Some(panel) = svis.as_mut() {
                        panel.open = tab == 7;
                        if panel.open {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                panel.show(
                                    ui,
                                    workspace,
                                    id,
                                    locale,
                                    probe.as_deref().or(completed_probe.as_deref()),
                                );
                            });
                            return;
                        }
                    }
                    if let Some(panel) = subifs.as_mut() {
                        panel.open = tab == 7;
                        if panel.open {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                panel.show(ui, workspace, id, locale);
                            });
                            return;
                        }
                    }
                    if let Some(draft) = draft.as_mut() {
                        draft.open = tab == 2;
                    }
                    if let Some(tree) = tree.as_mut() {
                        tree.open = tab == 3;
                    }
                    if let Some(security) = security.as_mut() {
                        security.open = tab == 6;
                        if security.open {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                dhcp_snooping_drafts
                                    .entry(id)
                                    .or_default()
                                    .show(ui, workspace, id, locale);
                                dhcp_snooping_ui::show_leases(ui, workspace, id, locale);
                                ui.separator();
                                security.show(
                                    ui,
                                    workspace,
                                    id,
                                    locale,
                                    probe.as_deref_mut().or(completed_probe.as_deref_mut()),
                                );
                            });
                            return;
                        }
                    }
                    if let Some(aggregation) = aggregation.as_mut() {
                        aggregation.open = tab == 4;
                        if aggregation.open {
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                aggregation.show(ui, workspace, id, locale);
                                aggregation_monitor.show(ui, workspace, id, locale);
                            });
                            return;
                        }
                    }
                    if discovery.open {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            discovery.show(ui, workspace, id, locale);
                            discovery_monitor.show(ui, workspace, id, locale);
                        });
                        return;
                    }
                    if let Some(tree) = tree.filter(|tree| tree.open) {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            tree.show(ui, workspace, id, locale);
                            tree_monitor.show(ui, workspace, id, locale);
                        });
                        return;
                    }
                    if let Some(draft) = draft.filter(|draft| draft.open) {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            draft.show(ui, workspace, id, locale);
                        });
                        return;
                    }
                    if terminal.config_open {
                        terminal.configuration_ui(ui, workspace, id, locale);
                    }
                }
            };
            device_panels::window(&name, id, panel_area, preferred)
                .open(&mut shown)
                .show(ctx, &mut content);
            let close = close || !shown;
            if close {
                self.device_windows.remove(&id);
                if let Some(computer) = computers.get_mut(&id) {
                    computer.cancel_transfers();
                }
            }
        }
        if let Some(id) = focus.filter(|id| self.device_windows.contains(id)) {
            if !activation_drawn {
                self.focus_device_window = Some(id);
            }
            ctx.move_to_top(device_panels::layer(id));
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn panel_frame(
        app: &mut Desktop,
        ctx: &Context,
        area: egui::Rect,
        events: Vec<egui::Event>,
        focused: bool,
        time: f64,
    ) {
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 850.0),
                )),
                events,
                focused,
                time: Some(time),
                ..Default::default()
            },
            |ctx| app.show_device_panels(ctx, area),
        );
        assert_eq!(
            out.viewport_output.len(),
            1,
            "device panels must never allocate native child viewports"
        );
        assert!(out.viewport_output.contains_key(&egui::ViewportId::ROOT));
    }

    fn panel_rect(ctx: &Context, id: NodeId) -> egui::Rect {
        ctx.memory(|m| m.area_rect(device_panels::id(id))).unwrap()
    }

    fn pointer(pos: egui::Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn multiple_device_panels_stay_open_move_resize_and_focus_without_child_surfaces() {
        let ctx = Context::default();
        let mut app = Desktop::with_recovery(
            &ctx,
            "managed panels test".into(),
            recovery::Recovery::at(None),
        );
        assert!(app.workspace.add(Kind::Pc));
        let a = app.workspace.selected.unwrap();
        assert!(app.workspace.add(Kind::Pc));
        let b = app.workspace.selected.unwrap();
        let base = app.workspace.topology.clone();
        let area = egui::Rect::from_min_max(egui::pos2(0.0, 75.0), egui::pos2(1280.0, 810.0));
        app.open_device_panel(a);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.1);
        app.open_device_panel(b);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.2);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.3);
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(b)));
        assert_eq!(app.device_windows.len(), 2);
        let a_before = panel_rect(&ctx, a);
        let b_before = panel_rect(&ctx, b);
        assert_ne!(a_before.min, b_before.min, "new panels are offset");
        assert!(area.contains_rect(a_before) && area.contains_rect(b_before));

        // Simulate native pointer drag on the active panel's title bar.
        let start = egui::pos2(b_before.center().x, b_before.top() + 11.0);
        let end = start + egui::vec2(135.0, 30.0);
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::PointerMoved(start), pointer(start, true)],
            true,
            1.0,
        );
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::PointerMoved(end)],
            true,
            1.1,
        );
        panel_frame(&mut app, &ctx, area, vec![pointer(end, false)], true, 1.2);
        let moved = panel_rect(&ctx, b);
        assert!(
            moved.min.x > b_before.min.x + 60.0,
            "title bar must move the panel: {moved:?}"
        );
        assert_eq!(
            panel_rect(&ctx, a),
            a_before,
            "drag must not move the other PC"
        );

        // Resize the same window using its lower-right edge.
        let start = moved.max - egui::vec2(2.0, 2.0);
        let end = start - egui::vec2(100.0, 70.0);
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::PointerMoved(start), pointer(start, true)],
            true,
            1.3,
        );
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::PointerMoved(end)],
            true,
            1.4,
        );
        panel_frame(&mut app, &ctx, area, vec![pointer(end, false)], true, 1.5);
        let resized = panel_rect(&ctx, b);
        assert!(
            resized.width() < moved.width() - 40.0,
            "bottom-right drag must resize: {moved:?} -> {resized:?}"
        );
        assert_eq!(panel_rect(&ctx, a), a_before);

        // Explicit reopening/switcher activation raises an already-open panel.
        app.open_device_panel(a);
        panel_frame(&mut app, &ctx, area, vec![], true, 1.6);
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(a)));
        assert_eq!(app.device_windows.len(), 2);
        // Simulate minutes idle and root OS focus loss. No disappearing panels.
        panel_frame(&mut app, &ctx, area, vec![], false, 240.0);
        panel_frame(&mut app, &ctx, area, vec![], true, 241.0);
        assert_eq!(app.device_windows.len(), 2);
        assert_eq!(
            app.workspace.topology, base,
            "panel operations never edit network topology"
        );

        app.close_device_panel(b);
        panel_frame(&mut app, &ctx, area, vec![], true, 242.0);
        assert!(!app.device_windows.contains(&b));
        assert!(app.device_windows.contains(&a));
        app.open_device_panel(b);
        panel_frame(&mut app, &ctx, area, vec![], true, 243.0);
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(b)));
        assert_eq!(app.device_windows.len(), 2);
    }

    #[test]
    fn device_panel_switcher_raises_from_real_menu_click() {
        let ctx = Context::default();
        let mut app = Desktop::with_recovery(
            &ctx,
            "managed menu test".into(),
            recovery::Recovery::at(None),
        );
        assert!(app.workspace.add(Kind::Pc));
        let a = app.workspace.selected.unwrap();
        assert!(app.workspace.add(Kind::Pc));
        let b = app.workspace.selected.unwrap();
        let caption = format!(
            "{} · #{}",
            app.workspace.topology.node(a).unwrap().name,
            a.get()
        );
        let area = egui::Rect::from_min_max(egui::pos2(0.0, 75.0), egui::pos2(1280.0, 810.0));
        let frame = |app: &mut Desktop, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1280.0, 850.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::TopBottomPanel::top("device-switcher-test").show(ctx, |ui| {
                        app.device_panel_switcher(ui);
                    });
                    app.show_device_panels(ctx, area);
                },
            )
        };
        // Topmost text comes from the menu, not the similarly named
        // device-window title painted in a lower layer.
        let text_position = |output: &egui::FullOutput, text: &str| {
            output.shapes.iter().rev().find_map(|clipped| {
                if let egui::Shape::Text(shape) = &clipped.shape
                    && shape.galley.text() == text
                {
                    return Some(shape.visual_bounding_rect().center());
                }
                None
            })
        };
        app.open_device_panel(a);
        let _ = frame(&mut app, vec![]);
        app.open_device_panel(b);
        let _ = frame(&mut app, vec![]);
        let initial = frame(&mut app, vec![]);
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(b)));
        let menu = text_position(&initial, "Device panels (2)").unwrap();
        let _ = frame(
            &mut app,
            vec![egui::Event::PointerMoved(menu), pointer(menu, true)],
        );
        let _ = frame(&mut app, vec![pointer(menu, false)]);
        let opened = frame(&mut app, vec![]);
        let target = text_position(&opened, &caption).unwrap();
        assert!(
            target.y < area.min.y + 30.0,
            "the selector item must be in the actual opened menu"
        );
        let _ = frame(
            &mut app,
            vec![egui::Event::PointerMoved(target), pointer(target, true)],
        );
        let _ = frame(&mut app, vec![pointer(target, false)]);
        let _ = frame(&mut app, vec![]);
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(a)));
        assert_eq!(app.device_windows.len(), 2);
    }

    #[test]
    fn switching_managed_cli_panels_keeps_independent_keyboard_targets() {
        let ctx = Context::default();
        let mut app = Desktop::with_recovery(
            &ctx,
            "managed CLI test".into(),
            recovery::Recovery::at(None),
        );
        assert!(app.workspace.add(Kind::Switch));
        let a = app.workspace.selected.unwrap();
        assert!(app.workspace.add(Kind::Switch));
        let b = app.workspace.selected.unwrap();
        let area = egui::Rect::from_min_max(egui::pos2(0.0, 75.0), egui::pos2(1280.0, 810.0));
        app.open_device_panel(a);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.1);
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::Text("first".into())],
            true,
            0.2,
        );
        assert_eq!(app.terminals[&a].input, "first");
        assert!(device_panels::owns_keyboard(&ctx, &app.device_windows));
        app.open_device_panel(b);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.3);
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::Text("second".into())],
            true,
            0.4,
        );
        assert_eq!(app.terminals[&b].input, "second");
        assert_eq!(app.terminals[&a].input, "first");
        app.open_device_panel(a);
        panel_frame(&mut app, &ctx, area, vec![], true, 0.5);
        panel_frame(
            &mut app,
            &ctx,
            area,
            vec![egui::Event::Text(" again".into())],
            true,
            0.6,
        );
        assert_eq!(app.terminals[&a].input, "first again");
        assert_eq!(app.terminals[&b].input, "second");
        assert_eq!(ctx.top_layer_id(), Some(device_panels::layer(a)));
        assert!(device_panels::owns_keyboard(&ctx, &app.device_windows));
    }

    #[test]
    fn settings_gui_command_log_never_exposes_private_payload_and_undo_is_atomic() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let Some(pc) = ws.selected else {
            panic!("PC not added");
        };
        let before = ws.topology.clone();
        let address = netlab_topology::HostIpv4::new("10.0.0.10".parse().unwrap(), 24).unwrap();
        ws.gui_console()
            .cli_set_running_host_ipv4(pc, Some(address))
            .unwrap();
        ws.gui_console()
            .cli_set_running_host_gateway(pc, Some("10.0.0.1".parse().unwrap()))
            .unwrap();
        use netlab_topology::wireless;
        ws.gui_console()
            .cli_set_running_wireless(
                pc,
                Some(wireless::Config {
                    role: wireless::Role::Client,
                    network: wireless::NetworkName::new("Lab").unwrap(),
                    lesson: wireless::Lesson::Wpa2,
                    passphrase: wireless::Passphrase::new("never-log-test-password"),
                    ipv4: None,
                }),
            )
            .unwrap();
        ws.record_if_changed(before.clone());
        let log = ws
            .local_console
            .drain(pc)
            .into_iter()
            .map(|event| event.display)
            .collect::<Vec<_>>();
        assert!(
            log.iter()
                .any(|line| line == "netlab set wireless [redacted]")
        );
        assert!(
            !log.iter()
                .any(|line| line.contains("never-log-test-password"))
        );
        assert!(log.iter().any(|line| line.contains("netlab set host-ipv4")));
        assert!(
            log.iter()
                .any(|line| line.contains("netlab set host-gateway"))
        );
        assert!(ws.history(false));
        assert_eq!(
            ws.topology.host_ipv4(pc, false),
            before.host_ipv4(pc, false)
        );
        assert!(ws.local_console.drain(pc).is_empty());
        let mut page = DevicePage::new(Profile::Server, None);
        page.mode = 4;
        assert!(page.valid_mode());
    }

    #[test]
    fn device_page_defaults_and_type_reconciliation_are_profile_aware() {
        for (profile, model, expected) in [
            (Profile::Router, None, 2),
            (Profile::Switch, None, 1),
            (Profile::Computer, None, 1),
            (Profile::Server, None, 1),
            (Profile::Computer, Some(EquipmentModel::IpPhone), 0),
            (Profile::Server, Some(EquipmentModel::InternetCloud), 2),
            (Profile::Hub, None, 0),
        ] {
            let mut page = DevicePage::new(profile, model);
            assert_eq!(page.mode, expected);
            assert!(page.valid_mode());
            page.mode = 99;
            page.reconcile(profile, model);
            assert_eq!(page.mode, expected);
        }
        // Even a previously valid mode must not be carried to another type.
        let mut page = DevicePage::new(Profile::Router, None);
        page.mode = 1;
        page.reconcile(Profile::Server, None);
        assert_eq!(page.mode, 1);
        page.mode = 2;
        page.reconcile(Profile::Computer, None);
        assert_eq!(page.mode, 1);
        page.mode = 2;
        page.reconcile(Profile::Computer, Some(EquipmentModel::IpPhone));
        assert_eq!(page.mode, 0);
        assert!(page.valid_mode());
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn device_pages_reset_on_real_document_open_but_survive_layout_changes() {
        let temp = tempfile::tempdir().unwrap();
        let router_path = temp.path().join("router.cnl");
        let phone_path = temp.path().join("phone.cnl");
        let make_document = |phone: bool| {
            let mut ws = Workspace::new();
            for _ in 0..3 {
                assert!(ws.add(Kind::Pc));
            }
            if phone {
                assert!(ws.add_model(EquipmentModel::IpPhone));
            } else {
                assert!(ws.add(Kind::Router));
            }
            let id = ws.selected.unwrap();
            (ws.topology, id)
        };
        let (router_doc, id) = make_document(false);
        let (phone_doc, phone_id) = make_document(true);
        assert_eq!(id, phone_id, "real saved projects reuse node numbers");
        netlab_project_format::save(&router_path, &router_doc).unwrap();
        netlab_project_format::save(&phone_path, &phone_doc).unwrap();
        let ctx = Context::default();
        let mut app = Desktop::with_recovery(
            &ctx,
            "device page regression".into(),
            recovery::Recovery::at(None),
        );
        app.queue_open(router_path.clone());
        assert_eq!(app.workspace.topology, router_doc);
        app.device_windows.insert(id);
        let mut page = DevicePage::new(Profile::Router, None);
        page.mode = 3; // Voice/Wi-Fi, unavailable on an IP Phone.
        app.device_pages.insert(id, page);
        let pos = Position { x: -210, y: 416 };
        assert!(app.workspace.change(Change::Move {
            node: id,
            position: pos
        }));
        assert_eq!(app.device_pages[&id].mode, 3);
        assert!(app.device_windows.contains(&id));
        app.history(false);
        assert_eq!(app.device_pages[&id].mode, 3);
        assert!(app.device_windows.contains(&id));

        // Reopen another project via production file-open path. A mere pending
        // confirmation or a cancellation must not clear the current tabs.
        assert!(app.workspace.change(Change::Move {
            node: id,
            position: pos
        }));
        app.queue_open(phone_path.clone());
        assert!(matches!(app.pending_file, Some(FileAction::Open)));
        assert_eq!(app.device_pages[&id].mode, 3);
        app.cancel_file_action();
        assert_eq!(app.device_pages[&id].mode, 3);
        assert!(app.device_windows.contains(&id));
        app.queue_open(phone_path);
        let discard = app.pending_file.take().unwrap();
        app.apply_file_action(discard);
        assert_eq!(app.workspace.topology, phone_doc);
        assert!(app.device_pages.is_empty());
        assert!(app.device_windows.is_empty());
        let phone = app.workspace.topology.node(id).unwrap();
        let page = app
            .device_pages
            .entry(id)
            .or_insert_with(|| DevicePage::new(phone.profile, phone.model));
        page.reconcile(phone.profile, phone.model);
        assert_eq!(
            page.mode, 0,
            "phone opens directly on Physical, never stale Voice/Wi-Fi"
        );
        app.queue_open(router_path);
        assert_eq!(app.workspace.topology, router_doc);
        assert!(app.device_pages.is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn repeated_document_reopen_discards_edits_and_bounds_history() {
        let start = std::time::Instant::now();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("document-cycle.cnl");
        let ctx = Context::default();
        let mut app = Desktop::with_recovery(
            &ctx,
            "Headless document test".into(),
            recovery::Recovery::at(None),
        );
        let mut initial = Workspace::new();
        assert!(initial.add_model(EquipmentModel::Switch2960));
        let switch = initial.selected.unwrap();
        for port in 0..10 {
            let kind = if port == 0 { Kind::Router } else { Kind::Pc };
            assert!(initial.add(kind));
            let node = initial.selected.unwrap();
            assert!(initial.change(Change::Connect {
                a: Endpoint { node, port: 0 },
                b: Endpoint { node: switch, port },
                cable: None,
            }));
        }
        let cable = initial.topology.links().next().unwrap().0;
        netlab_project_format::save(&path, &initial.topology).unwrap();
        let original = std::fs::read(&path).unwrap();
        let saved = initial.topology;
        let mut mutations = 0;
        let mut descriptor_samples = Vec::new();
        for cycle in 0..50 {
            app.queue_open(path.clone());
            assert_eq!(app.path.as_deref(), Some(path.as_path()));
            assert_eq!(app.workspace.topology, saved);
            assert!(!app.workspace.dirty);
            assert!(app.workspace.undo.is_empty());
            assert!(app.workspace.redo.is_empty());
            assert_eq!(app.workspace.runtime.len(), 11);
            app.device_windows.insert(switch);
            app.selected_cable = Some(cable);

            // Ten longer cycles overflow history on purpose; the remainder
            // exercise reopening and discarding with short edit sessions.
            let moves = if cycle < 10 { 38 } else { 13 };
            for offset in 1..=moves {
                assert!(app.workspace.change(Change::Move {
                    node: switch,
                    position: Position {
                        x: 100 + offset,
                        y: 210
                    },
                }));
                assert_eq!(
                    app.workspace.topology.node(switch).unwrap().position.x,
                    100 + offset
                );
            }
            assert!(app.workspace.change(Change::Rename {
                node: switch,
                name: format!("Edited switch {cycle}"),
            }));
            assert!(app.workspace.change(Change::Disconnect(cable)));
            assert_eq!(app.workspace.topology.links().count(), 9);
            assert_eq!(
                app.workspace.undo.len(),
                HISTORY_LIMIT.min((moves + 2) as usize)
            );
            mutations += moves + 2;
            assert!(app.workspace.history(false));
            assert_eq!(app.workspace.topology.links().count(), 10);
            assert!(app.workspace.history(true));
            assert_eq!(app.workspace.topology.links().count(), 9);

            app.file_action(FileAction::New);
            assert!(matches!(app.pending_file, Some(FileAction::New)));
            assert!(app.workspace.dirty);
            if cycle == 0 {
                app.cancel_file_action();
                assert_eq!(app.workspace.topology.links().count(), 9);
                app.file_action(FileAction::New);
            }
            let discard = app.pending_file.take().unwrap();
            app.apply_file_action(discard);
            assert!(app.path.is_none());
            assert!(app.workspace.runtime.is_empty());
            assert!(app.workspace.undo.is_empty());
            assert!(app.workspace.redo.is_empty());
            assert!(app.device_windows.is_empty());
            assert!(app.selected_cable.is_none());
            if [4, 14, 24, 34, 49].contains(&cycle)
                && let Ok(fds) = std::fs::read_dir("/dev/fd")
            {
                descriptor_samples.push(fds.count());
            }
        }
        assert_eq!(mutations, 1000);
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
        eprintln!(
            "50 document cycles; {mutations} edits + 100 undo/redo operations; fd samples={descriptor_samples:?}; {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn model_workspace_reopens_with_high_port_links_and_canonical_labels() {
        use std::{io::Cursor, net::Ipv4Addr};
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let a = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let b = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let model = ws.selected.unwrap();
        assert!(ws.history(false));
        assert!(ws.topology.node(model).is_none());
        assert!(ws.history(true));
        let switch = ws.topology.node(model).unwrap();
        let model_kind = switch.model;
        assert_eq!(model_kind, Some(EquipmentModel::Switch2960));
        let port = switch.port(23).unwrap();
        assert_eq!(
            port_label(model_kind.is_some(), 23, port),
            "FastEthernet0/24"
        );
        assert_eq!(switch.max_copper_speed(23), Some(100));
        assert_eq!(switch.max_copper_speed(25), Some(1000));
        let a_ip = Ipv4Addr::new(192, 0, 2, 1);
        let b_ip = Ipv4Addr::new(192, 0, 2, 2);
        for (host, addr, port) in [(a, a_ip, 23), (b, b_ip, 25)] {
            ws.topology
                .set_running_host_ipv4(
                    host,
                    Some(netlab_topology::HostIpv4::new(addr, 24).unwrap()),
                )
                .unwrap();
            assert!(ws.change(Change::Connect {
                a: Endpoint {
                    node: host,
                    port: 0
                },
                b: Endpoint { node: model, port },
                cable: Some(Medium::Copper),
            }));
        }
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        let reopened = Workspace::with_topology(reopened).unwrap();
        assert_eq!(reopened.topology, ws.topology);
        assert!(
            netlab_packet_core::project_echo(&reopened.topology, a, b_ip)
                .unwrap()
                .rtt
                .is_some()
        );
    }

    #[test]
    fn ipv4_editor_names_ports_using_the_actual_router_layout() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let default_router = ws.selected.unwrap();
        assert!(ws.add_custom(
            Profile::Router,
            CustomLayout {
                copper: 4,
                fast_ethernet: 0,
                uplink: 0
            },
        ));
        let custom_router = ws.selected.unwrap();

        for (router, expected) in [
            (default_router, "Serial0/0"),
            (custom_router, "GigabitEthernet0/2"),
        ] {
            let endpoint = Endpoint {
                node: router,
                port: 2,
            };
            let descriptor = ws
                .topology
                .node(router)
                .unwrap()
                .port(endpoint.port)
                .unwrap();
            assert!(ws.topology.permits_interface_ipv4(endpoint));
            assert_eq!(descriptor.name, expected);
            assert_eq!(
                netlab_device_cli::device_interface_name(&ws.topology, router, endpoint.port),
                Some(expected),
            );
        }
    }

    #[test]
    fn generic_l3_model_has_named_l2_ports_and_remains_isolated_across_vlans() {
        use netlab_topology::{
            HostIpv4,
            vlan::{Id, Port, SwitchConfig},
        };
        use std::net::Ipv4Addr;
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::GenericL3Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.history(false));
        assert!(ws.history(true));
        assert_eq!(
            netlab_device_cli::device_interface_name(&ws.topology, switch, 7),
            Some("GigabitEthernet0/8")
        );
        let [a, b] = [0, 7].map(|port| {
            assert!(ws.add(Kind::Pc));
            let host = ws.selected.unwrap();
            let address = Ipv4Addr::new(192, 0, 2, 10 + port as u8);
            ws.topology
                .set_running_host_ipv4(host, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
            assert!(ws.change(Change::Connect {
                a: Endpoint {
                    node: host,
                    port: 0
                },
                b: Endpoint { node: switch, port },
                cable: Some(Medium::Copper),
            }));
            (host, address)
        });
        let ping = |p: &Project| {
            netlab_packet_core::project_echo(p, a.0, b.1)
                .unwrap()
                .rtt
                .is_some()
        };
        assert!(ping(&ws.topology));
        let vid = Id::new(20).unwrap();
        let mut config = SwitchConfig::default();
        config
            .registry_mut()
            .configure(vid, "LAN20".into())
            .unwrap();
        config.set_port(7, Port::Access { id: vid });
        ws.topology.set_running_switch_vlan(switch, config).unwrap();
        assert!(!ping(&ws.topology));
    }

    #[test]
    fn switch_interface_status_follows_cnl_and_live_forwarding_ports() {
        use netlab_packet_core::svi::{InterfaceId, State};
        use netlab_topology::{
            HostIpv4,
            svi::{Config, Interface},
            vlan::{Allowed, Id, Port, SwitchConfig},
        };
        use std::{io::Cursor, net::Ipv4Addr};
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::GenericL3Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let host = ws.selected.unwrap();
        let host_port = Endpoint {
            node: host,
            port: 0,
        };
        let member = Endpoint {
            node: switch,
            port: 0,
        };
        ws.topology
            .set_running_host_ipv4(
                host,
                Some(HostIpv4::new(Ipv4Addr::new(192, 0, 2, 10), 24).unwrap()),
            )
            .unwrap();
        let destination = Ipv4Addr::new(192, 0, 2, 11);
        let vid = Id::new(20).unwrap();
        let identity = InterfaceId { switch, vlan: vid };
        let default = InterfaceId {
            switch,
            vlan: Id::DEFAULT,
        };
        let calc = |project: &Project, identity| {
            netlab_packet_core::start_project_echo(project, host, destination)
                .unwrap()
                .switch_interface_state(identity)
        };
        let mut config = Config::default();
        let mut entry = Interface {
            vlan: vid,
            ipv4: HostIpv4::new(Ipv4Addr::new(192, 0, 2, 1), 24).unwrap(),
            enabled: false,
        };
        assert_eq!(calc(&ws.topology, identity), None);
        config.set(entry).unwrap();
        ws.topology
            .set_running_switch_interfaces(switch, config.clone())
            .unwrap();
        assert_eq!(
            calc(&ws.topology, identity),
            Some(State::AdministrativelyDown)
        );
        entry.enabled = true;
        config.set(entry).unwrap();
        config
            .set(Interface {
                vlan: Id::DEFAULT,
                ipv4: HostIpv4::new(Ipv4Addr::new(198, 51, 100, 1), 24).unwrap(),
                enabled: true,
            })
            .unwrap();
        ws.topology
            .set_running_switch_interfaces(switch, config)
            .unwrap();
        assert_eq!(calc(&ws.topology, identity), Some(State::VlanMissing));
        assert_eq!(calc(&ws.topology, default), Some(State::NoForwardingMember));
        assert!(ws.change(Change::Connect {
            a: host_port,
            b: member,
            cable: Some(Medium::Copper)
        }));
        assert_eq!(calc(&ws.topology, default), Some(State::Up));

        let mut vlan = SwitchConfig::default();
        vlan.registry_mut().configure(vid, "LAN20".into()).unwrap();
        vlan.set_port(0, Port::Access { id: vid });
        ws.topology
            .set_running_switch_vlan(switch, vlan.clone())
            .unwrap();
        let project_file =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let mut stored = netlab_project_format::read_from(project_file)
            .unwrap()
            .project;
        let old_probe = netlab_packet_core::start_project_echo(&stored, host, destination).unwrap();
        assert_eq!(old_probe.switch_interface_state(identity), Some(State::Up));
        assert_eq!(calc(&stored, default), Some(State::NoForwardingMember));
        stored.set_running_port(member, false).unwrap();
        assert!(!old_probe.matches_project(&stored));
        assert_eq!(calc(&stored, identity), Some(State::NoForwardingMember));
        stored.set_running_port(member, true).unwrap();
        stored.set_power(switch, false).unwrap();
        assert_eq!(calc(&stored, identity), Some(State::DeviceOff));
        stored.set_power(switch, true).unwrap();
        let mut allowed = Allowed::default();
        allowed.set(vid, false);
        vlan.set_port(
            0,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed,
            },
        );
        stored.set_running_switch_vlan(switch, vlan).unwrap();
        assert_eq!(calc(&stored, identity), Some(State::NoForwardingMember));
        assert_eq!(calc(&stored, default), Some(State::Up));

        use netlab_topology::port_security::{Config as Security, Port as Policy, Violation};
        let mut access = SwitchConfig::default();
        access
            .registry_mut()
            .configure(vid, "LAN20".into())
            .unwrap();
        access.set_port(0, Port::Access { id: vid });
        stored.set_running_switch_vlan(switch, access).unwrap();
        let mut security = Security::default();
        security.set_port(
            0,
            Some(Policy::new(1, Violation::Shutdown, vec![[2, 0, 0, 0, 0, 99]]).unwrap()),
        );
        stored.set_running_port_security(switch, security).unwrap();
        let mut probe = netlab_packet_core::start_project_echo(&stored, host, destination).unwrap();
        assert_eq!(probe.switch_interface_state(identity), Some(State::Up));
        while probe.step() {}
        assert!(probe.view().port_security.status(member).unwrap().disabled);
        assert_eq!(
            probe.switch_interface_state(identity),
            Some(State::NoForwardingMember)
        );
        assert!(probe.recover_access_port(&stored, member));
        assert_eq!(probe.switch_interface_state(identity), Some(State::Up));
    }

    #[test]
    fn nim_workspace_undo_reopen_and_transfer_over_second_slot() {
        use netlab_packet_core::serial::{Error as TransferError, transfer};
        use netlab_topology::{LinkState, SerialRole};
        use std::io::Cursor;
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Router4331));
        let r1 = ws.selected.unwrap();
        let change = |ws: &mut Workspace, module| ws.set_nim_module(r1, NimSlot::Two, module);
        let undo = ws.undo.len();
        assert_eq!(
            change(&mut ws, Some(NimModule::Serial2T)),
            Err(netlab_topology::Error::NimRequiresPowerOff)
        );
        assert_eq!(ws.undo.len(), undo);
        ws.topology.set_power(r1, false).unwrap();
        change(&mut ws, Some(NimModule::Serial2T)).unwrap();
        assert_eq!(ws.undo.len(), undo + 1);
        assert!(ws.history(false));
        assert!(ws.topology.node(r1).unwrap().port(5).is_none());
        assert!(ws.history(true));
        let router = ws.topology.node(r1).unwrap();
        assert_eq!(router.port(5).unwrap().name, "Serial0/2/0");
        assert!(router.port(3).is_none());
        assert!(ws.add(Kind::Router));
        let r2 = ws.selected.unwrap();
        let serial = Endpoint { node: r1, port: 5 };
        let peer = Endpoint { node: r2, port: 2 };
        assert!(ws.change(Change::Connect {
            a: serial,
            b: peer,
            cable: Some(Medium::Serial),
        }));
        let undo = ws.undo.len();
        assert_eq!(
            change(&mut ws, None),
            Err(netlab_topology::Error::PortOccupied)
        );
        assert_eq!(ws.undo.len(), undo);
        ws.topology.set_power(r1, true).unwrap();
        assert_eq!(
            ws.topology.serial_status(serial).unwrap().role,
            SerialRole::Dce
        );
        assert_eq!(
            transfer(&ws.topology, serial, 128),
            Err(TransferError::LinkDown(LinkState::SerialNeedsClock))
        );
        ws.topology
            .set_running_clock(serial, Some(2_000_000))
            .unwrap();
        assert_eq!(ws.topology.link_state(serial), Some(LinkState::Up));
        let sent = transfer(&ws.topology, serial, 128).unwrap();
        assert_eq!(sent.peer, peer);
        assert_eq!(sent.bytes, 128);
        use netlab_topology::{
            HostIpv4,
            routing::{Network, Static, Table},
        };
        let left_ip = "192.0.2.10".parse().unwrap();
        let right_ip = "198.51.100.10".parse().unwrap();
        let left_router = "192.0.2.1".parse().unwrap();
        let right_router = "198.51.100.1".parse().unwrap();
        let left_serial = "203.0.113.1".parse().unwrap();
        let right_serial = "203.0.113.2".parse().unwrap();
        for (port, addr, prefix) in [
            (Endpoint { node: r1, port: 0 }, left_router, 24),
            (Endpoint { node: r2, port: 0 }, right_router, 24),
            (serial, left_serial, 30),
            (peer, right_serial, 30),
        ] {
            ws.topology
                .set_running_interface_ipv4(port, Some(HostIpv4::new(addr, prefix).unwrap()))
                .unwrap();
        }
        let mut host_pair = Vec::new();
        for (router, address, gateway, remote, hop) in [
            (r1, left_ip, left_router, right_ip, right_serial),
            (r2, right_ip, right_router, left_ip, left_serial),
        ] {
            assert!(ws.add(Kind::Pc));
            let host = ws.selected.unwrap();
            host_pair.push((host, remote));
            assert!(ws.change(Change::Connect {
                a: Endpoint {
                    node: host,
                    port: 0
                },
                b: Endpoint {
                    node: router,
                    port: 0
                },
                cable: Some(Medium::Copper),
            }));
            ws.topology
                .set_running_host_ipv4(host, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
            ws.topology
                .set_running_host_gateway(host, Some(gateway))
                .unwrap();
            let mut routes = Table::default();
            routes
                .put(Static {
                    destination: Network::containing(remote, 24).unwrap(),
                    next_hop: hop,
                })
                .unwrap();
            ws.topology
                .set_running_static_routes(router, routes)
                .unwrap();
        }
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        assert_eq!(reopened, ws.topology);
        assert_eq!(transfer(&reopened, serial, 128).unwrap(), sent);
        let reverse = transfer(&reopened, peer, 128).unwrap();
        assert_eq!(reverse.peer, serial);
        assert_eq!(reverse.delivered_at, sent.delivered_at);
        for (host, remote) in host_pair {
            let report = netlab_packet_core::project_echo(&reopened, host, remote).unwrap();
            assert!(report.rtt.is_some());
            assert!(report.trace.iter().any(|entry| matches!(entry.action,
                netlab_packet_core::Action::Sent { headers, .. } if headers.is_serial())));
        }
    }

    #[test]
    fn cable_effects_commit_as_one_edit_and_survive_reopening() {
        use std::{io::Cursor, net::Ipv4Addr};
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let a = Endpoint {
            node: ws.selected.unwrap(),
            port: 0,
        };
        assert!(ws.add(Kind::Pc));
        let b = Endpoint {
            node: ws.selected.unwrap(),
            port: 0,
        };
        let [a_ip, b_ip] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        for (port, addr) in [(a, a_ip), (b, b_ip)] {
            ws.topology
                .set_running_host_ipv4(
                    port.node,
                    Some(netlab_topology::HostIpv4::new(addr, 24).unwrap()),
                )
                .unwrap();
        }
        assert!(ws.change(Change::Connect {
            a,
            b,
            cable: Some(Medium::Copper)
        }));
        let get_effects = |ws: &Workspace| ws.topology.links().next().unwrap().1.copper_effects;
        let id = ws.topology.links().next().unwrap().0;
        let undo_before = ws.undo.len();
        let effects = LinkEffects {
            delay_ms: 2,
            loss_per_mille: 1_000,
            seed: 42,
            rate_kbps: Some(1_000),
        };
        let edit = || Change::SetLinkEffects { link: id, effects };
        assert!(ws.change(edit()));
        assert!(ws.change(edit()));
        assert_eq!(ws.undo.len(), undo_before + 1);
        assert!(ws.history(false));
        assert!(get_effects(&ws).is_disabled());
        assert!(ws.history(true));
        assert_eq!(get_effects(&ws), effects);
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        let report = netlab_packet_core::project_echo(&reopened, a.node, b_ip).unwrap();
        assert!(report.rtt.is_none());
        let lost = report.trace.iter().find(|entry| matches!(entry.action,
            netlab_packet_core::Action::Dropped { at, reason: netlab_packet_core::Drop::LinkLoss } if at == b
        )).unwrap();
        assert!(lab_trace(Locale::Ru, lost).contains("Кадр потерян на кабеле"));
        assert!(lab_trace(Locale::En, lost).contains("Simulated cable loss"));
    }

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
            term.execute(&mut ws, id, Locale::En, None);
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

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn host_editor_requires_valid_cidr_but_can_clear_it() {
        let ip = parse_ipv4("192.0.2.9 / 24").unwrap();
        assert_eq!(format_ipv4(ip), "192.0.2.9/24");
        assert_eq!(parse_ipv4(" "), Ok(None));
        assert_eq!(
            format_ipv4(parse_ipv4("192.0.2.9").unwrap()),
            "192.0.2.9/24"
        );
        assert_eq!(format_ipv4(parse_ipv4("10.0.0.1").unwrap()), "10.0.0.1/8");
        assert_eq!(
            format_ipv4(parse_ipv4("172.16.0.1").unwrap()),
            "172.16.0.1/16"
        );
        assert_eq!(
            format_ipv4(parse_ipv4("10.1.2.3/27").unwrap()),
            "10.1.2.3/27"
        );
        assert!(parse_ipv4("224.0.0.1").is_err());
        assert!(parse_ipv4("192.0.2.9/").is_err());
        let mut field = String::from("10.2.3.4");
        autofill_ipv4_prefix(&mut field);
        assert_eq!(field, "10.2.3.4/8");
        let mut field = String::from("10.2.3.4/24");
        autofill_ipv4_prefix(&mut field);
        assert_eq!(field, "10.2.3.4/24");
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
            Position { x: 66, y: -4 }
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
    fn exact_saved_cable_state_clears_dirty_in_both_history_directions() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        assert!(ws.change(Change::Connect {
            a: Endpoint { node: pc, port: 0 },
            b: Endpoint {
                node: switch,
                port: 0
            },
            cable: None,
        }));
        let saved = ws.topology.clone();
        let cable = saved.links().next().unwrap().0;
        let mut ws = Workspace::with_topology(saved.clone()).unwrap();
        assert!(!ws.dirty);
        assert!(ws.change(Change::Disconnect(cable)));
        assert!(ws.dirty);
        let edited_revision = ws.revision;
        assert!(ws.history(false));
        assert_eq!(ws.topology, saved);
        assert!(!ws.dirty);
        assert!(ws.revision > edited_revision);
        assert!(ws.history(true));
        assert!(ws.dirty);
        ws.mark_saved();
        assert!(!ws.dirty);
        assert!(ws.history(false));
        assert!(ws.dirty);
        assert!(ws.history(true));
        assert!(!ws.dirty);
    }

    #[test]
    fn undo_connect_explains_counter_only_difference_without_recycling_link_ids() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(Kind::Switch));
        let switch = ws.selected.unwrap();
        ws.mark_saved();
        assert!(!ws.has_only_unsaved_id_counters());

        let connect = || Change::Connect {
            a: Endpoint { node: pc, port: 0 },
            b: Endpoint {
                node: switch,
                port: 0,
            },
            cable: None,
        };
        assert!(ws.change(connect()));
        let first = ws.topology.links().next().unwrap().0;
        assert!(!ws.has_only_unsaved_id_counters());
        assert!(ws.history(false));
        assert!(ws.dirty);
        assert!(ws.has_only_unsaved_id_counters());
        assert!(ws.topology.links().next().is_none());

        assert!(ws.history(true));
        assert!(!ws.has_only_unsaved_id_counters());
        assert!(ws.history(false));
        assert!(ws.change(connect()));
        assert!(ws.topology.links().next().unwrap().0 > first);
        assert!(ws.history(false));
        assert!(ws.has_only_unsaved_id_counters());
        ws.detach_checkpoint(true);
        assert!(!ws.has_only_unsaved_id_counters());
    }

    #[test]
    fn history_never_marks_unsaved_allocator_or_recovered_state_clean() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.history(false));
        assert!(ws.topology.node(pc).is_none());
        assert!(ws.dirty); // The next allocated ID is now different.

        for recovered in [false, true] {
            let mut ws = Workspace::with_topology(Project::default()).unwrap();
            ws.detach_checkpoint(recovered);
            assert_eq!(ws.dirty, recovered);
            assert!(ws.add(Kind::Pc));
            assert!(ws.history(false));
            assert!(ws.dirty);
        }
    }

    #[test]
    fn russian_catalog_labels_are_not_truncated_in_either_theme() {
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            let ctx = egui::Context::default();
            let mut app = Desktop::new(&ctx, "test".into());
            app.locale = Locale::Ru;
            app.dark = theme == egui::Theme::Dark;
            ctx.set_theme(theme);
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1120.0, 710.0),
                    )),
                    ..Default::default()
                },
                |ctx| app.catalog(ctx),
            );
            for kind in [Kind::Pc, Kind::Server, Kind::Switch, Kind::Router] {
                let caption = app.locale.get(kind.label());
                let found = output.shapes.iter().any(|clipped| match &clipped.shape {
                    egui::Shape::Text(shape) => {
                        shape.galley.text() == caption && !shape.galley.elided
                    }
                    _ => false,
                });
                assert!(
                    found,
                    "catalog must show {caption} without ellipsis at the standard width"
                );
            }
            assert_eq!(app.workspace.topology.nodes().count(), 0);
        }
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
    fn pdu_acl_drop_labels_preserve_direction_and_number_in_both_locales() {
        use netlab_packet_core::{Action, Drop, Entry};
        use netlab_topology::acl::Direction;
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let at = Endpoint {
            node: ws.selected.unwrap(),
            port: 1,
        };
        let row = |locale, reason| {
            lab_trace(
                locale,
                &Entry {
                    time: Tick(6),
                    action: Action::Dropped { at, reason },
                },
            )
        };
        let explicit = Drop::AclDenied {
            direction: Direction::In,
            rule: Some(1),
        };
        let implicit = Drop::AclDenied {
            direction: Direction::Out,
            rule: None,
        };
        assert_eq!(
            row(Locale::En, explicit),
            "  6  dropped · Blocked by ACL (inbound, rule 1) · 1:2"
        );
        assert_eq!(
            row(Locale::Ru, explicit),
            "  6  отброшено · Заблокировано ACL (входящий трафик, правило 1) · 1:2"
        );
        assert!(row(Locale::En, implicit).contains("outbound, implicit deny"));
        assert!(row(Locale::Ru, implicit).contains("исходящий трафик, запрет по умолчанию"));
        assert!(row(Locale::Ru, Drop::NoEchoReply).contains("Нет ответа ICMP"));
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
