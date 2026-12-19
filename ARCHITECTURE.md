# CardBoard NetLab — архитектура

Редакция 1.0 проектной документации · 19.12.2026  
Связанные документы: [SPECIFICATION.md](SPECIFICATION.md), [ROADMAP.md](ROADMAP.md), [TESTING.md](TESTING.md), [AGENTS.md](AGENTS.md).

Это целевое устройство системы. Псевдокод, названия crates, API и версии форматов ниже — проектные контракты, не утверждение о существующей реализации. Технические решения могут уточняться через ADR при сохранении требований.

## 1. Принципы

1. **Native-first**: Rust, egui, wgpu с Metal на Apple Silicon, desktop без WebView и Rosetta; минимум платформенного кода.
2. **Offline-first**: независимые виртуальные проекты; реальная сеть только через явно разрешённый gateway.
3. **Simulation-first**: headless движок — единственный владелец рабочего состояния сети. GUI, CLI и SDK — клиентские адаптеры одного command/query API.
4. **Determinism-first**: виртуальное время, стабильный порядок событий, воспроизводимые random seed; реальные внешние эффекты выделены отдельно.
5. **Explicit capabilities**: устройство реализует набор способностей своего профиля. Неподдерживаемая команда отклоняется, а не вызывает пустой success.
6. **Fail safely**: invalid input — типизированный Result, ресурсы ограничены, операции атомарны, проект восстанавливаем.
7. **Independent compatibility**: Packet Tracer — отдельный адаптер, не модель всей системы. Собственные интерфейс и ресурсы, исходный код независим.
8. **Incremental extensibility**: сначала простые внутренние trait/registry; публичный стабильный SDK только после проверки контрактов. Не создавать все будущие crates пустыми каталогами на этапе 01.

## 2. Системный контекст

```mermaid
flowchart TD
    U["Пользователь: GUI / терминал"] --> D["Desktop: egui / wgpu"]
    H["Headless CLI / тесты / API (F)"] --> A["Application: commands / queries / projects"]
    D --> A
    A --> E["Simulation Engine: virtual clock + scheduler"]
    E --> N["Devices / ports / links / protocol stack"]
    N --> S["Virtual services / apps / VFS"]
    E --> O["Events / diagnostics / read models"]
    O --> A
    A --> P["Project model + storage (.cnl)"]
    P --> C["Compatibility adapter (PKT/PKA/PKZ, gated)"]
    N --> G["Virtual Internet Gateway"]
    G --> B["Policy + asynchronous host I/O"]
    B --> X["macOS sockets / physical network"]
```

Диаграмма показывает взаимодействие в рантайме, не направление Cargo-зависимостей. API, UI и хранение не получают произвольную mutable-ссылку на внутреннее состояние; все изменения проходят валидацию и очередь команд.

| Слой | Ответственность | Не должен делать |
|---|---|---|
| Domain / model | IDs, конфиги, профили, топология, ошибки, capability, события, схемы | Не знает egui, Tokio, сеть хоста, формат Cisco |
| Packet/Protocol | Кадры, пакеты, сериализация, конечные автоматы, таймеры, алгоритмы сетевой обработки | Не знает GUI или storage, не вызывает сокеты ОС |
| Simulation engine | Часы, scheduler, события, владельцы device state, лимиты | Не обращается к файлам хоста или UI напрямую |
| Application | Команды пользователя, read model, lifecycle проекта, история, coordination | Не дублирует расчёт сетевых протоколов |
| Persistence | ZIP/schema, миграции, atomic save, recovery, экспорт | Не меняет running simulation в обход command |
| Presentation | Editor, inspector, terminals, events/diagnostics | Не подменяет сетевые ответы и не владеет истинным состоянием |
| Platform / Gateway | Диалоги, путь к данным, системные сокеты, права, host I/O | Не даёт прямой доступ из virtual apps, отключён по умолчанию |
| Extension / Integration | Импорт, SDK, WASM, collaboration | Не нарушает доменные ограничения, не загружает код в ядро без изоляции |

## 3. Cargo Workspace и зависимости

Предварительная структура. Добавлять модуль/crate только при фактической ответственности, начать с небольшого набора. Единый репозиторий; не плодить отдельные копии проекта или папки на этап.

```text
CardBoard-NetLab/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── LICENSE / NOTICE / CHANGELOG.md / README.md
├── SPECIFICATION.md / ARCHITECTURE.md / ROADMAP.md / TESTING.md / AGENTS.md
├── apps/
│   ├── desktop/             # приложение и интеграция с окнами
│   └── cli/                 # headless команды и сценарии
├── crates/
│   ├── domain/              # ids, configs, topology, capabilities
│   ├── packets/             # структуры/кодеки/checksums
│   ├── simulation-core/     # scheduler, engine, state, actions, events
│   ├── protocols/           # l1/l2/l3/l4 + control-plane
│   ├── devices/             # profiles, device runtime, port/modules
│   ├── services/            # DHCP/DNS/HTTP/прочие службы
│   ├── virtual-apps/        # CMD, браузер, клиенты, VFS
│   ├── cli-engine/          # парсер command grammar и sessions
│   ├── app-core/            # command/query, projects, undo, snapshots
│   ├── project-format/      # versioned storage, migrations, safe import
│   ├── cisco-compat/        # адаптер с отдельной проверкой
│   ├── gateway/             # policy + virtual-to-host flow relay
│   ├── ui/                  # canvas, dock, device views
│   ├── platform/            # адаптеры ОС, native integration
│   ├── diagnostics/         # read models, metrics, errors, PCAP
│   ├── localization/        # каталог переводов
│   ├── assessment/          # F: учебные задания
│   ├── collaboration/       # F: authoritative host
│   └── plugin-runtime/      # F: sandbox
├── integrations/            # F: MCP, Python SDK, REST/WS
├── profiles/                # versioned JSON/TOML manifests
├── assets/                  # оригинальные и явно лицензированные
├── locales/{ru-RU,en-US}/
├── fixtures/                # минимальные открытые тестовые проекты
├── tests/                   # сквозные сценарии, headless harness
├── benchmarks/
└── docs/
    ├── adr/
    ├── protocols/
    ├── compatibility/
    └── stages/
```

**Правило зависимостей:** domain и packets внизу; simulation-core использует domain/packets и абстракции исполнительных устройств. Реализации протоколов/devices/services используют узкие порты взаимодействия и не импортируют app-core/ui. App-core собирает их и зависит от движка/хранилища. UI/CLI зависят от app-core; gateway и platform реализуют адаптеры внешнего I/O. Запрещены циклические зависимости; при цикле вынести минимальный контракт, не объединять всё в один god crate. Реализации выбираются в composition root.

| Компонент | Выбор / кандидат |
|---|---|
| Rust | Актуальный стабильный toolchain, закрепить rust-toolchain.toml, MSRV в Cargo.toml после проверки. Cargo.lock обязателен для приложения. |
| UI / GPU | egui/eframe, wgpu, winit или интеграция через eframe; проверить macOS multi-viewport, native dialogs, clipboard, scaling/theme и Metal. |
| UI docking | Совместимая библиотека docking либо собственная минимальная оболочка по результатам прототипа. |
| Serialization | serde, serde_json, TOML; строгие схемы, enum с versioning. |
| Errors/logging | thiserror/anyhow (по слоям), tracing + ограниченная локальная запись. |
| Networking | Собственный виртуальный стек; возможен smoltcp для участков L3/L4 только после сравнительного PoC, если не скрывает необходимую пакетную наблюдаемость. Tokio/socket2 — кандидаты для host I/O. |
| Project archive | Rust ZIP библиотека с проверяемыми лимитами и atomic replace; checksums; native file picker. |
| Localization | Fluent или аналог с pluralization, fallback и live reload. |
| WASM | Wasmtime или совместимый sandbox; выбор после 1.0 и теста ресурсов/изоляции. |
| Tests | cargo test, proptest, cargo-fuzz/libFuzzer, cargo nextest при пользе, Criterion или стандартный benchmark harness. |
| Licensing | cargo-deny/audit или эквивалент; SBOM, NOTICE, контроль лицензий данных и ресурсов. |

Версии библиотек и API не фиксировать до проверки их совместимости; не использовать устаревшие примеры вслепую. Любая зависимость добавляется для конкретной задачи с оценкой лицензии, размера, поддержки ARM64, безопасности и производительности. Небольшой Swift/Obj-C системный мост допустим только при необходимости и ADR, основной графический интерфейс остаётся Rust.

## 4. Модель данных и инварианты

### 4.1 Идентификаторы

Типизированные устойчивые IDs (ProjectId, DeviceId, PortId, LinkId, ModuleId, SessionId, PacketId, EventId). Названия, позиции и IP не ключи. ID сохраняется при переименовании и перемещении; при копировании новые ID и, где необходимо, MAC; копирование IP может создать учебно значимый конфликт — предупредить, не менять тайно.

```rust
// Conceptual sketch; concrete types may be refined in an ADR.
struct ProjectModel {
    schema_version: u32,
    id: ProjectId,
    topology: Topology,
    configurations: DeviceConfigs,
    workspace: WorkspaceLayout,
    virtual_fs: VirtualFiles,
}
struct DeviceConfig {
    id: DeviceId,
    name: String,
    kind: DeviceKind,
    profile: ProfileRef,          // id + exact version or embedded definition
    hardware: HardwareConfig,
    running: RunningConfig,
    startup: StartupConfig,
    power: PowerState,
}
struct PortConfig {
    id: PortId,
    owner: DeviceId,
    canonical_name: String,
    medium: Medium,
    admin: AdminState,
    speed: SpeedSetting,
    duplex: DuplexSetting,
    mtu: u16,
    mode: PortMode,
}
struct LinkConfig {
    id: LinkId,
    a: PortId,
    b: PortId,
    medium: CableKind,
    characteristics: LinkCharacteristics,
}
```

**Раздельно:** сохранённые конфигурации и модель проекта (редактируемая), вычисленное живое состояние (ARP, MAC, DHCP leases, NAT sessions, TCP states, adjacency, pending packets), состояние UI (viewports, layout) и runtime snapshots. Функции показа обращаются к read model. Сохранение проекта всегда включает конфигурацию; сохранение динамического состояния — отдельная опция, не требуется для нормального открытия топологии.

Инварианты:

- каждый PortId принадлежит существующему устройству, LinkId уникален, оба endpoints существуют, ограничения среды/портов валидны;
- link oper-up выводится из power обеих сторон, admin, совместимости, согласования скорости/duplex/clock и состояния среды;
- L2 и L3 настройки одного порта совместимы с профилем; VLAN/tagging/native VLAN проверяются структурно;
- уникальность MAC обеспечивается генерацией; дубликаты IP и конфигурационные ошибки могут быть частью лабораторной и моделируются с диагностикой, а не всегда запрещаются;
- недействительные ссылки в импортируемом проекте не приводят к частичной мутации текущей сети;
- поведение зависит от профиля, включая номера и имена интерфейсов, а не видимой иконки;
- remove меняет graph и очищает/инвалидирует связанные события, сессии, таблицы и observer references.

### 4.2 Profile Registry

Версионированный декларативный профиль входной модели:

```toml
# Example, illustrative, not verified Cisco hardware data.
id = "netlab.router.generic"
version = "1.0.0"
kind = "router"
display_name = "Universal router"
capabilities = ["ipv4", "static-routing", "dhcp-server", "rip-v2"]
[[ports]]
name = "GigabitEthernet0/0"
aliases = ["Gi0/0", "G0/0"]
medium = "copper-ethernet"
speeds_mbps = [10, 100, 1000]
default_admin = "down"
[[slots]]
id = "slot-1"
allowed_modules = ["serial-2port", "ethernet-2port"]
```

Профиль совместимости моделирует только проверенные особенности, например numbering конкретного ISR, switchports и PoE. Не использовать непроверенные параметры как факт о железе. Декларативная схема валидируется до регистрации, поддерживается миграция, профили с конфликтами ID изолируются. При сохранении проекта закрепляется точная версия и необходимые определения; отсутствие профиля при открытии — понятный placeholder **только как недоступное устройство с блокировкой симуляции соответствующих цепочек**, а не работоспособная заглушка.

### 4.3 Конфигурация и CLI

Typed configuration tree: interface L2/L3, route configuration, DHCP pools, routes, ACL rules order, service config, security, users, telephony. Running-config — текущая настройка. Startup-config — отдельно сохранённый снимок командой copy/write. Сохранение файла проекта не перетирает startup и running друг другом.

Инициализация при power cycle: применить startup-config по правилам устройства и сбросить соответствующую динамику; пользовательское сохранение проекта обеспечивает открытие того же running и startup состояния. При удалении saved device CLI-сессии завершаются с причиной.

```text
User interaction -> Parse/validate -> DeviceCommand
 -> Application authorization / revision check
 -> Engine transaction at event boundary
 -> Apply typed config & schedule protocol changes
 -> ConfigChanged + resulting events -> GUI read model / CLI output
```

Undo/Redo — история редактирования (топология/настройки и изменения через CLI, где обратимость обеспечена), не перемотка всех пакетов. Инверсия конфигурации вызывает переинициализацию затронутых состояний обычным путём. Для необратимых внешних действий предупреждение, отдельная история; F replay — иной механизм.

## 5. Дискретно-событийное ядро (REQ-14–21, REQ-31–33)

### 5.1 Планировщик

Виртуальное время целое (например наносекунды u64, проверка переполнения; не float). Priority queue по (due_time, sequence), последовательный tie-breaker, не полагаться на случайный обход HashMap. Event включает target ID и generation/epoch для отменённых устройств/линков; удаление устройства инвалидирует старые таймеры. RNG детерминированный, seed хранится в сценарии; в offline сравнить итоговый state hash и trace в тесте.

```text
EventEnvelope { at, ordinal, target, generation, context, kind }
EventKind:
  FrameTx / FrameArrival / LinkChanged / PowerChanged
  ProtocolTimer / Retransmit / LeaseExpired
  ConfigChanged / UserTraffic / ServiceRequest
  ExternalResult (nondeterministic boundary, explicit)
```

Scheduler выполняет очередное событие, доставляет его устройству, получает новые действия; action handler валидирует и планирует их. Все заметные переходы — события, use monotonic virtual time. Таймеры отменяемы/коалесцируются; no zero-time infinite reschedule, ограничение шагов на одну отметку времени и общего бюджета выполнения.

Realtime pacing определяется монотонным wall clock, симуляция выполняет ограниченные batches и пропускает промежуточные кадры визуализации, но не сетевые события; при перегрузке показать отставание, не «ускорить» сеть ложным успешным результатом. Simulation step выполняет ровно следующее событие (фильтры отображения независимы). Step/play/pause/speed сериализованы. Чисто виртуальная сеть допускает fast-forward, внешние соединения — только realtime 1×.

### 5.2 Модель пакета и pipeline

```text
Virtual app
 -> Transport socket (TCP/UDP/ICMP request)
 -> L3 route selection / local stack
 -> neighbor resolution (ARP/NDP)
 -> L2 frame + optional tag
 -> Egress interface: ACL / stateful / QoS / link state
 -> Cable/radio delay + serialization + impairments
 -> Ingress validate -> L2 learning/forwarding or L3 input
 -> Routing / firewall / NAT / service
 -> Response via the same stack
```

Точный порядок NAT/ACL/CBAC lookup, ingress/egress фильтров, TTL и route selection задаётся документом конкретного профиля и проверяется позитивными/негативными эталонами, а не предполагается единым для всех устройств. Пакеты — immutable shared buffers или ownership, копирование при изменении заголовков; отдельные метаданные (origin, path, trace ID) не являются байтами Ethernet. Checksum/length разбираются и проверяются на границах; unsupported frame -> drop reason.

**L1:** порт state machine, очереди TX/RX, bandwidth вычисляет serialization delay, задержка канала/длина, clock на serial, переговоры Ethernet, link failure. Packet loss/jitter/bit errors seeded. MTU/drop и counters соответствуют реальному пути. Виртуальная radio-medium доставляет только ассоциированным/допустимым устройствам, с F моделью помех.

**L2:** таблица MAC (VLAN, MAC) -> egress port с aging, unknown unicast/broadcast flooding в пределах VLAN, исключение входящего порта, STP state и trunk/access semantics, Native VLAN mismatch, port security, aggregations. В петлях защита бюджета событий независимо от STP; при аварийном ограничении simulation paused/overloaded с диагностикой, не выдать silent success.

**L3:** локальные сети, RIB route candidates с источником / admin distance / metric, FIB longest-prefix match, next-hop resolution с обнаружением recursion/loop; ARP/NDP retries and expiration, TTL/hop limit, ICMP errors. Dynamic protocols используют собственные пакеты, adjacency/neighbor state и timers; не заполнять таблицы из глобального графа сети вместо обмена RIP/OSPF/EIGRP. Convergence оценивается по событиям, remove link перерасчитывает маршруты.

**L4:** виртуальные sockets, endpoint bind, TCP connection FSM, seq/ack, windows, retransmissions, state cleanup, UDP datagrams, timeouts. Сервис обращается к локальному socket API, никогда не ищет удалённый сервис напрямую. Фрагментация/MTU и особенности учебных протоколов документируются отдельными conformance профилями.

**Безопасность:** ordered ACL rule evaluator (direction/prefix/wildcard/protocol/ports), implicit deny для заданного списка, connection tracking по 5-tuple с направлением/состоянием/тайм-аутами; NAT translation table и collision handling; CBAC добавляет только необходимые временные разрешения обратного трафика. Изменение правила или выключение порта корректно влияет на новые/действующие сессии по documented model. Virtual authorization не равна authority macOS.

### 5.3 Интерфейсы компонентов

```rust
// illustrative, not a finalized SDK:
trait DeviceBehavior {
    fn on_event(&mut self, event: DeviceEvent, ctx: &mut DeviceContext)
        -> Result<Vec<DeviceAction>, DeviceError>;
}
trait VirtualTransport {
    fn bind(&mut self, endpoint: Endpoint) -> Result<VirtualSocketId, SocketError>;
    fn send(&mut self, socket: VirtualSocketId, data: PacketBytes)
        -> Result<(), SocketError>;
}
trait CommandHandler {
    fn execute(&self, ctx: &CommandContext, args: ParsedArgs)
        -> Result<CommandPlan, CliError>;
}
```

Context позволяет планировать события, видеть локальное состояние и объявленные capability, но не произвольно мутировать чужие устройства. Устройство не держит runtime handle сокетов хоста. Ошибки протоколов преобразуются в диагностические записи/drop; внутренние нарушения инварианта — безопасная остановка/снимок, не маскируются как normal network drop.

## 6. Потоки, очереди, read models и производительность

- Desktop главный поток рисует UI, отвечает на input/macOS window events. На каждом кадре — минимальные dirty updates, spatial index/culling для схемы, кэш иконок/текста, views не обходят весь packet history. Не держать блокирующие locks в render loop.
- App service: менеджер проектов и асинхронных операций. Для каждого активного проекта логический single-writer engine actor; предпочтительно управляемый worker/ограниченный пул, а не неограниченное количество потоков. UI отправляет команды через bounded channel, получает immutable ViewSnapshot / deltas с revision и EventBatch.
- Сохранение, импорт, экспорт, PCAP, запись и тяжелые вычисления выполняются вне отрисовки. Barrier создаёт согласованный snapshot на границе событий.
- Host I/O — отдельный async runtime с лимитами; результат приходит обратно сообщением ExternalResult. Никогда не await внутри virtual scheduler на физическое соединение.
- Backpressure: при заполнении command queue вернуть Busy/Retry, не потерять конфигурацию. Опциональные UI telemetry batches могут коалесцироваться с явным счётчиком пропусков. Потеря сетевого кадра допустима только по модели очереди/линка, с причиной и счётчиком. Лимиты scheduler превышены → pause/diagnostic, не silently drop.
- Watchdog отслеживает heartbeat/revision progress и обнаруживает зависание; graceful shutdown устанавливает cancel, закрывает gateways, сохраняет recovery при необходимости. Rust panic boundary применим только там, где состояние восстановимо; непредсказуемое состояние не продолжать использовать. Вопрос отдельного процесса для рискованных импортёров/WASM — ADR после PoC.
- Журналы структурированы (severity/project/device/protocol/code), локальная ротация/лимиты, приватные данные и пароли не логируются, автоматической отправки нет.

## 7. CLI / GUI / виртуальные приложения

### 7.1 Командный интерпретатор

Registry строится по grammar tree + mode/capability. Lexer сохраняет позиции ошибок. Учитывает кавычки/аргументы, диапазоны, IPv4/IPv6, wildcard, aliases. Уникальный префикс сокращается, неоднозначный отклоняется. Context help и Tab вычисляются тем же parser, что execute. Предпочтительно выдавать CommandPlan (typed query / mutation) до исполнения; при ошибке parsing/validation ни одного изменения.

Session state отдельно по (ProjectId, DeviceId, SessionId): auth/role, mode, interface selection, history, terminal size, pagination, output. Console session идёт через виртуальный консольный интерфейс/кабель; SSH/Telnet — через модель сети, authentication и соответствующую service. Локальная панель CLI представляет управленческий доступ к выбранному устройству и действует в рамках профиля. Для GUI и CLI единые typed commands.

Config import: сначала parse+validate в независимой копии, перечень неизвестных команд и номера строк, затем explicit commit; по умолчанию all-or-nothing. Batch CLI — последовательные команды с понятным результатом каждой, режим atomic import отдельно. Экспорт текста — из дерева с устойчивым порядком; секреты не логируются, экспорт несекретного варианта предлагается по умолчанию.

### 7.2 Desktop, службы и VFS

ApplicationRegistry/services capability хранит id/version и host-independent settings. Виртуальный путь файла нормализован, не разыменовывает host symlink и не содержит host absolute path. Квоты на файл, устройство, проект; permission model отдельна от ОС. Импорт/экспорт файла через native dialog → staging → проверка размеров → VFS.

DHCP client/server/relay state machine: broadcast DORA, аренда, T1/T2, release/renew, collision/exhaustion; option 150 как конфигурация телефона. DNS service — запросы по виртуальному транспортному сокету; поддерживает TTL/negative response, cache локальный. HTTP: server maps virtual URL/host/path to VFS, return status; браузер обрабатывает bytes безопасным ограниченным рендерером. Никаких внешних webviews или системного URL loading для выполнения запроса. Для F HTML/CSS/JS — изолированный рендер и JS runtime без host/file/network capability; внешний трафик маршрутизируется через VirtualTransport. Для реального HTTPS (через gateway) — специальный TLS client над виртуальным TCP с нормальной проверкой hostname/certs; при отсутствии такого клиента явно unsupported, не снижать безопасность.

## 8. Хранение и совместимость (REQ-37–41)

### 8.1 Контейнер

```text
example.cnl
  manifest.json                    schema/version/id/features
  topology.json                    nodes, links, positions
  devices/<id>.json                exact profile reference, settings
  configurations/<id>/running.json
  configurations/<id>/startup.json
  files/<id>/<safe-relative-path>  virtual filesystem
  workspace.json                   layout, groups, labels
  profiles/<id>-<version>.json     embedded needed profiles
  simulation/snapshot.bin          OPTIONAL, own schema version
  preview.png                      OPTIONAL, not authoritative
  checksums.json                   integrity, not a signature
```

Manifest: format magic, schema_version, minimum_reader_version, app_version, project_id, created/modified, required capabilities, component lengths/checksums, optional metadata. Запрет произвольного выполнения данных архива. Unknown required features → безопасный read-only/отказ; неизвестные optional fields сохранять при round trip, если контракт заявляет сохранение, иначе предупредить. Source file не меняется при migration/import: результат в отдельной копии. Snapshot совместим только с указанной версией ядра/формата, иначе конфиг открывается с предупреждением о сбросе динамики.

Save protocol:
1. Engine barrier, consistency check, create immutable save snapshot с dirty revision.
2. Write temp file в том же каталоге, flush/sync, проверка структуры/целостности.
3. Atomic replace и sync каталога там, где доступно; сохранить предыдущую валидную копию/rotation. При ошибке исходник остаётся.
4. Mark clean только если сохранённая revision совпадает с текущей; иначе остаётся dirty.
5. Автосохранение — recovery snapshot отдельно от исходного документа; timestamp/revision, последний валидный слот и безопасная ротация. При аварии показать выбор восстановления, не перезаписывать исходник автоматически.

Safe import: ограничить uncompressed size, entry count, nesting, ratio, max JSON depth, количество устройств/ports/links, VFS; запрет абсолютных paths, .., duplicate entries, symlinks, zip-slip, malformed references, integer overflow. Внешние разрешения, особенно gateway и API, всегда сбрасываются. Внешний файл никогда не исполняется.

### 8.2 Cisco compatibility boundary

```text
External file / documented bridge
 -> Version detection + sandboxed decode
 -> External DTO (source version + known/unknown fields)
 -> Mapping + validation -> Neutral project model
 -> Diagnostics + loss report -> explicit user commit
Neutral project model
 -> Target profile selection + preflight
 -> Version-specific encoder/authorized bridge
 -> temp output + validation + real target verification
```

Слой не зависит от UI, не меняет живую сеть до подтверждения. Режим совместимости — ruleset над обычной моделью. Каждая mapping rule содержит source/target version, feature, status и evidence ID. Preserve opaque data только если это разрешено, безопасно и даёт доказанную обратимость; неизвестные элементы не выполняются. PKA не обходить защиты, изолировать учебную логику. Разрешённые fixtures — собственные или явно лицензированные, без публикации личных данных. Этап 00 фиксирует пределы технического/лицензионного доступа. При провале — ADR и решение владельца, не приставлять расширение .pkt к ZIP.

## 9. Internet Gateway (REQ-34–36)

### 9.1 Реализация outbound

Gateway внутри топологии завершает виртуальный Ethernet/IP boundary, имеет IP/MAC и routing behavior в модели. Для разрешённого TCP потока соединение со стороны виртуальных клиентов устанавливается моделью TCP state machine; физический TCP stream создаётся отдельно через host socket. Relay переносит ограниченные буферы в обе стороны и отражает ошибки в виртуальный транспорт; unicast UDP associations с тайм-аутами, DNS forwarding только по разрешённой политике. Это flow-level user-space NAT/relay, а не сырое туннелирование IP. Реальный peer видит адрес исходящего интерфейса Mac (в публичном интернете — адрес вышестоящего NAT/VPN при наличии).

```text
FlowKey = { project, gateway, virtual_protocol, virtual_src_ip:port,
            external_dst_ip:port }
FlowState = { virtual_endpoint, host_socket_token, status, last_activity,
              bytes_up/down, pending_buffers, policy_revision }
```

На каждом new flow: session consent → protocol/port policy → DNS/route policy → проверить конкретный resolved IP → socket connect → map token. При ошибке connect вернуть virtual RST/unreachable/timeout согласно реализации; не fake ping. На входе читать только соответствующий token текущей policy/revision. На закрытии/тайм-ауте/pause/gateway disable/project close — отменить операции и освободить sockets. UDP принимает ответы лишь допустимого counterpart; контроль размера датаграмм/фрагментации, limits и expiry.

Для виртуальных ACL/NAT всё выглядит как обычный пакет к downstream шлюзу. Внешний результат снова проходит модель gateway -> links -> middleboxes -> host. Виртуальные DNS/HTTP/SSH не могут использовать host standard library networking напрямую, кроме boundary adapter. Не включать promiscuous bridging, ARP в реальную LAN, UPnP или реальные DHCP offers.

### 9.2 Политика по умолчанию

- Нет сетевой активности до явного локального действия пользователя. Согласие не хранится как активная permission в документе и не переносится при импорте/сессию.
- Default deny LAN/host, loopback, link-local, private/shared/special-use/multicast/broadcast IP и текущие локальные prefixes, mapped IPv6 и адреса интерфейсов хоста. Проверить route/interface и destination после DNS; редиректы и повторный resolve проверяются заново. Политика учитывает VPN/изменения маршрутов ОС; если гарантировать ограничение нельзя — fail closed.
- Нет порта inbound в 1.0. Redirects не обходят gateway. DNS forwarder использует пользовательский/явно разрешённый resolver и отдельную контролируемую политику, не открывая общий доступ к LAN. Ограничения потоков, per-project budget, bandwidth и rate limit.
- Realtime 1×: host time не управляется scheduler. При pause/Simulation/snapshot restoring — explicit close/timeout, никакого сохранения реальных сокетов. Record/replay F хранит ограниченные события и payload только с согласием, исключает секреты насколько возможно и предупреждает о конфиденциальности.
- Тестовый adapter может подставлять контролируемый endpoint по отдельной injection policy. Production policy не разблокировать ради тестов.

F Host/LAN Gateway и port forwarding имеют самостоятельные scopes с отдельным согласием, bind address и правилами; не выставлять слушатель на 0.0.0.0 по умолчанию. Настройка выбора host interface только при подтверждённой поддержке OS; в противном случае честно показывать неподдерживаемость. ICMP/Ping и IPv6 через gateway отдельные spike. Не заявлять, что host network меняется через NAT по правилам ОС.

## 10. Диагностика, educational, API, плагины, совместная работа

### 10.1 Observability

Event record: stable id, virtual timestamp, project/device/interface, protocol, direction, parent packet/event, action (send/receive/drop/transform/timer/config), reason code, selected metadata. Data plane и logging не одно и то же. Event list — ограниченный ring, отображает пропущенные entries. Detailed capture opt-in, лимит байтов/секунд/пакетов, метрики ресурсов. PCAP корректно формируется из сериализованных packet bytes только доступного link type; не предполагается реальный capture с Mac. Симуляционные snapshot включает engine clock, RNG, queue stable-order, state и config revision; replay возвращает тот же digest при одинаковом input. Несовместимые snapshots — отказ.

### 10.2 Assessment (F)

Activity model отделён от проекта: initial topology reference, protected rubric, rules, score weights, evidence labels, lock permissions, hints, reset. Running assessment открывает копию проекта или отдельный sandbox simulation. Rules типа device.config, packet.reaches, service.reply, network.denies, route.learned; time-budget/cancellation. Не зашивать единственный допустимый ответ там, где требуется проверка поведения. Локальный отчёт включает pass/fail/unsupported и причину. Правила из внешних файлов как данные; пользовательские сценарии через sandbox, без arbitrary host code. Локальные блокировки педагогические, не DRM-гарантия.

### 10.3 Public automation (REQ-44/45)

App command envelope: project id, command id, expected revision, capability token, typed payload; response result, resulting revision, structured diagnostics. Queries возвращают ограниченный snapshot/pagination. Headless/CLI использует то же ядро. F Rust SDK — типизированные контракты; Python — согласованный IPC/API binding; REST versioned routes local-only default, WebSocket events; MCP tools вызывают те же commands и проверки разрешений. Runtime API disabled default, explicit startup, auth token из secure local storage, loopback, ограничение запросов, защита от cross-origin локальных запросов. Нет доступа к arbitrary paths и реальному gateway без отдельного согласия. Скрипты/хуки не выполняют shell macOS.

### 10.4 WASM extensions (F)

WASM runtime — process/sandbox with versioned imports, no ambient FS/network, limits (fuel/time/memory, number of calls/events), deterministic API for virtual protocols, explicit capabilities и подписанные/локальные install files с проверкой integrity. Native dynamic library loading запрещена. Ошибки/недоступность плагина ведут к остановке только его работы или безопасной паузе проекта с отчётом, без повреждения файла. Protocol plugin не имеет доступа к host sockets. Набор UI extensions — декларативные панели/контролы, не произвольный нативный render hook. Сохранять plugin id/version requirements; safe mode не запускает неизвестные плагины.

### 10.5 Shared editing (F, выбран вариант Б)

Authoritative host владеет simulation и revision; другие peers отправляют typed commands и получают ordered deltas/checkpoints. Один проект на сессию. Idempotency key, expected revision, role permissions, конфликт редактирования конкретного устройства: lock или optimistic revision с явным reject/rebase. Heartbeat и resume from last acknowledged revision; полная resync при gap. Шифрование и аутентификация, проверка сообщений/квот; подключения по явной команде. Guest не может включить host Internet Gateway или раскрыть host filesystem. Disconnect — не повреждает сохранённую топологию. Никакого обязательного dedicated server, classroom и tunnel между независимыми проектами.

## 11. macOS, UX и локализация

Platform facade охватывает окна, системные меню/диалоги, drag-drop, clipboard, file associations, пути данных, secure settings, сеть и упаковку. Metal backend проверять на настоящем macOS ARM64, включая sleep/wake, дисплеи разной плотности, suspend/resume и window resize. Linux/Windows headless сборки не подтверждают macOS GUI. Вне Apple платформ не использовать macOS API напрямую в crates ядра.

Settings: persistent per-user settings version, UI theme/locale/docking/Advanced Tools; проектные workspace настройки отдельно. Locale key IDs, RU/EN resources, plural/gender/format, fallback English; tests отсутствующих/лишних keys, glyph support. CLI языковая совместимость отделена от UI переводов. Собственные иконки и шрифты с NOTICE. Стандартный режим скрывает расширенные команды интерфейса, но никак не изменяет serialized network model.

## 12. Риски, ADR и подтверждаемые эксперименты

| Риск | Решение / необходимое доказательство |
|---|---|
| PKT проприетарный формат | Stage 00, разрешённые fixtures и проверка оригинальным Packet Tracer; согласие пользователя при partial/no-go. |
| UI docking/multi-window/Metal | Stage 02 prototype на целевом Mac, масштаб, панель/отдельные окна, отсутствие зависания. |
| Модель TCP и TLS | Сначала in-memory packet conformance и измерения; выбрать собственное/открытую зависимость через ADR, не обходить симуляцию. |
| Детерминизм при многопоточности | Single-writer engine, bounded inbox и stable ordering; offline replay tests. |
| Реальное время и пауза | Stage 14 host I/O PoC с отказом/close, политики адресов строгие. |
| Рост памяти истории | Bounded queues, capture quotas, checkpoint interval, benchmark; full replay opt-in F. |
| Сбой записи / миграций | Crash simulation и atomic save на настоящей ОС, backup/recovery. |
| Зависимости и упаковка | Зафиксировать версии, лицензии, архитектуру .app, clean install; подпись/notary отдельно. |
| Объём до 1.0 | Alpha для известных лабораторных, дальнейшие stages с независимыми тестами, F после. |

ADR хранит контекст, варианты, выбранное решение, последствия, измерение/тест и статус; изменения архитектурных границ не делаются только ради удобства текущего коммита.
