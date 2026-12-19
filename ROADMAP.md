# CardBoard NetLab — дорожная карта разработки

Редакция 1.0 проектной документации · 19.12.2026  
Связанные документы: [SPECIFICATION.md](SPECIFICATION.md), [ARCHITECTURE.md](ARCHITECTURE.md), [TESTING.md](TESTING.md), [AGENTS.md](AGENTS.md).

Порядок работ определяется целью: сначала доказать пригодность для сдачи практических, затем получить стабильно работающий учебный симулятор, затем развивать утверждённые профессиональные функции. Это не календарный прогноз. Не обещать дату релиза до исследования форматов и оценки протоколов.

## 1. Релизные контрольные точки

| Gate | Результат | Условие |
|---|---|---|
| G0 | Research | Реальный эксперимент PKT import/export; матрица версий и решение continue/partial/no-go. При no-go — согласие владельца на изменение цели. |
| G1 | Foundation | Нативная оболочка ARM64, базовый редактор, независимое ядро, безопасное сохранение. |
| G2 | Lab Alpha (0.x-alpha) | Работы 2, 3, 4, 5 (3 топологии), 6 (все документированные схемы), 6.5, 8 (2 схемы) работают сквозным образом. |
| G3 | Education Beta (0.x-beta) | Все основные L/R протоколы, устройства, службы, симуляция, шлюз; UX и RU/EN готовы, матрица совместимости опубликована. |
| G4 | 1.0.0 (macOS ARM64) | Все L/R + согласованные результаты G, отсутствие блокеров, измерения, восстановление, CNL round-trip, реальная DMG-проверка. |
| G5 | 1.x+ | Расширения, автоматизация, образовательные задания, совместная работа, профессиональная симуляция, другие платформы. |

Stage ветки — предложенные имена; порядок зависимостей обязателен. Каждый этап описывает реализуемый вертикальный срез. Общая Definition of Done в разделе 5 действует для каждого этапа без исключений. Не делать все стадии сразу и не дожидаться 1.0 ради получения Alpha.

## 2. Этапы до версии 1.0

### 00 — Исследование форматов Packet Tracer (G0)

**Ветка:** stage/00-compat-research · **База:** main (после инициализации репозитория и документов) · **REQ:** REQ-39, REQ-40, REQ-50, REQ-52.

- Определить фактическую версию/версии Packet Tracer преподавателя и доступную версию для оригинальных проверок (macOS/Windows). Запросить у владельца собственные .pkt-файлы, созданные версии, разрешение на использование; исходные DOCX — сценарии, не PKT.
- Изучить документированные/разрешённые способы interoperability, допустимость использования сторонних библиотек и ограничений формата; не обходить защиты, не заимствовать закрытые реализации.
- Создать матрицу fixtures: пустой проект, 2 hosts+switch, router/static IP, serial/VLAN, DHCP/DNS, ACL/CBAC и т. п.; записать версию, параметры и ожидаемый результат. Начать с PKT, PKA/PKZ отдельно.
- Минимальный PoC decode → neutral DTO → encode/разрешённый экспорт для редактируемого простого проекта. Сравнить топологию/настройки и фактическую передачу пакетов в целевой версии. Отдельно проверить оба направления, не ограничиваться сменой расширения.
- Если экспорт невозможен/не разрешён: сохранить результаты, указать категорию блокера и частичный объём. Согласовать следующий шаг с пользователем, до этого не считать G0 зелёным и не выдавать локальный релиз за готовность сдачи.

**Артефакты:** docs/compatibility/research.md, matrix.json или CSV, fixture manifest, ADR о допустимых средствах, воспроизводимые тесты/оригинальные проверки, статус GO / PARTIAL / NO-GO.  
**Приёмка:** TEST-COMPAT-01 и TEST-COMPAT-02 по реально доступному объёму. Для PARTIAL/NO-GO — явное документированное решение владельца. Не запускать следующую масштабную разработку вопреки этому решению.

### 01 — Репозиторий и основа ядра

**Ветка:** stage/01-foundation · **Зависимость:** 00 · **REQ:** REQ-01, REQ-08, REQ-14, REQ-44, REQ-48, REQ-50, REQ-52.

- Cargo Workspace, toolchain, lockfile, LICENSE Apache-2.0, README, CI, ADR, docs/stages, базовый headless CLI.
- Typed ids, domain types, command/query and errors, минимальные engine clock/queue и bounded execution; unit tests, deterministic seed. Без UI-зависимостей.
- Логирование, метрики, контроль зависимостей и лицензий; проверить сборку aarch64-apple-darwin. CI на доступных средах, macOS hardware verification отдельно.
- Зафиксировать версии, minimum macOS и тестовый Mac, исходную метрику запуска; автоматизация без реальной сети.

**Приёмка:** TEST-ENG-01/02, TEST-ISO-01, TEST-CI-01. Headless запускает воспроизводимый сценарий и корректно отклоняет невалидный command. Нет пустых «готовых» модулей.

### 02 — Нативная оболочка и дизайн

**Ветка:** stage/02-native-ui · **Зависимость:** 01 · **REQ:** REQ-01–03, REQ-06–08, REQ-48.

- egui/wgpu Metal prototype, собственный дизайн и оригинальный компактный каталог, центральный canvas и панели; native menubar/dialogs/clipboard по результату PoC.
- Живые RU/EN resources и темы, базовый UI command path; несколько окон устройств, dock layout и separate viewport PoC.
- Протестировать Retina, trackpad, scale, resize, горячие клавиши и отсутствие UI-thread блокирования. Не встраивать копию интерфейса Cisco.

**Приёмка:** TEST-UI-01, TEST-UI-02, TEST-LOC-01, TEST-PLAT-01; демонстрация на реальном Mac. Если недоступен Mac, статус blocked/unverified, не «passed».

### 03 — Топология, каталог и проектное хранение (G1)

**Ветка:** stage/03-topology-storage · **Зависимости:** 01, 02 · **REQ:** REQ-04, REQ-06, REQ-09–12, REQ-23, REQ-30, REQ-37/38/41.

- ПК, сервер, Router, L2 Switch, базовые декларативные профили, порт/модуль, canvas: drag/drop, link selection, validate, labels, zoom/pan, undo/redo.
- Typed mutations/read snapshots, независимые projects, error reporting. Copper, serial, console; automatic cable selection.
- Native ZIP project schema, version/checksum, explicit safe import, save/load, autosave, recovery, migration и fixture; хранить running и startup отдельно.
- Проверить сохранение новой топологии и перезапуск, не выдавать link placement за готовую сеть.

**Приёмка:** TEST-MODEL-01–03, TEST-PROJ-01–04, TEST-UI-03, TEST-ISO-02. G1 после нативной проверки save/load и без крашей. Предварительное расширение .cnl согласовано как рабочее предложение, окончательно закрепить ADR.

### 04 — Пакетное ядро, L1/L2, IPv4/ICMP

**Ветка:** stage/04-packet-core · **Зависимости:** 01, 03 · **REQ:** REQ-11/12/14–16/18/31/32/48.

- Уточнить scheduler, port/medium state machine, queues, frame codecs, MAC learning/aging/flooding, ARP, IPv4 subnet и ICMP echo/errors.
- Serial DCE/DTE timing/compatibility, operative status, speed/duplex/MTU и counters для поддерживаемых профилей.
- UDP и основание сокетов; Simple PDU и event list; слой ingress/egress, виртуальное время и причины drop.
- Не использовать graph reachability для ping. В отрицательных сценариях отсоединение, shutdown, wrong subnet, unresolved ARP и MTU дают наблюдаемые отказы.

**Приёмка:** TEST-ENG-01–03, TEST-LINK-01/02, TEST-ETH-01/02, TEST-IP-01, TEST-SIM-01. Ping на двух ПК через Switch и blocked при ошибке; trace содержит ARP + ICMP.

### 05 — CLI и Desktop для базовых работ

**Ветка:** stage/05-cli-desktop · **Зависимости:** 03, 04 · **REQ:** REQ-06, REQ-22–24, REQ-28/29/30, REQ-41/44.

- IOS-compatible parser registry: mode, interface, global, user/privileged, show, no, hostname, shutdown, ip address, copy/startup/reload, текстовый конфиг; aliases, error positions.
- PC Desktop IP Config + CMD, ipconfig/ping/arp/tracert/nslookup как протоколы становятся доступны, console terminal через кабель. GUI и CLI typed config.
- Формирование диагностического вывода из runtime; placeholder unavailable для не реализованных протоколов.
- Базовый headless command execution, экспорт конфигов; тест invalid command и неизвестного mode.

**Приёмка:** TEST-CLI-01–04, TEST-UI-04. Пример конфигурируется как GUI, так и командой с одинаковым состоянием; startup/running проверены после reload.

### 06 — DHCP, DNS, HTTP и TCP (работы №2, 3, 4)

**Ветка:** stage/06-services-basic · **Зависимости:** 04, 05 · **REQ:** REQ-18/22/23/25–30/42.

- Реальные для модели UDP/TCP states, timeouts, retransmit, виртуальные sockets. DHCP DORA, leases, pools, max users/start IP и exclusions, DHCP client на PC, DHCP server на Server/Router; CMD release/renew.
- DNS A, queries, NXDOMAIN/timeout; HTTP server + Desktop Browser; базовый VFS; запрет обхода стека. Settings через GUI и CLI.
- Сценарии практических №2 (2 PC), №3 (DNS+DHCP+web), №4 (router DHCP+5 PC); сохранить/открыть и повторить.

**Приёмка:** LAB-02/03/04, TEST-TCP-01, TEST-DHCP-01/02, TEST-DNS-01, TEST-SVC-01, TEST-ISO-01. При отключении службы или отказе ACL (после stage 10) запрос не должен работать; адреса не выдаются из exclusions.

### 07 — Статическая маршрутизация (работа №5)

**Ветка:** stage/07-static-routing · **Зависимости:** 04, 05, 06 · **REQ:** REQ-16/17/22/23/25/42.

- Connected/static/default, next-hop, route resolution, longest prefix, TTL/traceroute, routing tables, wrong return route; IP-подсети/CIDR/VLSM.
- Настройка GUI и IOS-CLI, несколько маршрутизаторов, DHCP на нужной стороне.
- Три отдельных fixtures по практической №5: 2 Router + 2 PC; 4 Router + 2 PC; 4 Router + 2 PC с изменённой адресацией/подсетями.

**Приёмка:** LAB-05A/B/C, TEST-ROUTE-01/02; удалить маршрут оборвать связь, восстановить, проверить маршрут и обратную доставку.

### 08 — RIP и динамический обмен (работа №6)

**Ветка:** stage/08-rip · **Зависимости:** 07 · **REQ:** REQ-17/22/23/42.

- RIPv2 packets/timers, network, version, no auto-summary, route updates, split horizon/poisoned route, route expiration и convergence, passive-interface по модели.
- GUI RIP и CLI, DHCP exclusions; 2, 4 Router сети + дополнительные схемы из отчёта. Не вычислять RIP глобальным shortest path без пакетов.
- Проверить line change и обновление маршрутов; RIPv1/RIPng — stage 12.

**Приёмка:** LAB-06A/B/C/D/E, TEST-RIP-01/02. Trace обмена обновлениями от реальных виртуальных маршрутизаторов.

### 09 — VLAN и Trunk (работа №8)

**Ветка:** stage/09-vlan · **Зависимости:** 04, 05; интеграция с 07/08 · **REQ:** REQ-15/22/23/42.

- VLAN registry, MAC table per VLAN, access/trunk tags, allowed/native VLAN, switchport mode, switchport access vlan, trunk allowed vlan add/remove.
- GUI VLAN и trunk, CLI modes config-vlan и config-if. Две учебные топологии: VLAN 2/3 через trunk и второй сценарий с GUI настройки; точные параметры извлечь из отчёта.
- Tests: внутри VLAN через 2 switches OK, меж VLAN без маршрутизации blocked, запрещённый trunk VLAN blocked. Не приписывать доступность общей подсети.

**Приёмка:** LAB-08A/B, TEST-VLAN-01/02, TEST-CLI-01. При конфликте с веткой 08 создать integration branch от main и выполнить все лабы.

### 10 — ACL и CBAC (работа №6.5), Lab Alpha (G2)

**Ветка:** stage/10-acl-cbac · **Зависимости:** 06, 07, 08, 09 · **REQ:** REQ-19/22/23/32/42/50.

- Standard/extended/named ACL, wildcard, ordered rules, in/out, implicit deny. TCP и ICMP CBAC inspection, state/temporary permit для return traffic, cleanup; правила из практической, включая OUTSIDE_IN.
- Тесты разрешённого исходящего TCP/ICMP, ответов, блокировки нового входящего и истечения состояния. CLI show counters/sessions; диагностика drop.
- Собрать все семь работ (подсценарии отдельно), воспроизводимые сценарии, native GUI smoke, save/reopen, offline. Если PKT spike дал рабочий минимум, дополнительно выполнить подтверждённый round-trip для реализованных функций.

**Приёмка:** LAB-065, TEST-ACL-01, TEST-CBAC-01/02, все LAB-* до G2; не оставлять незакрытых критических дефектов. Выпуск Alpha — не заявление о полноте уровня 1.0.

### 11 — Расширенная коммутация и оборудование

**Ветка:** stage/11-switching · **Зависимости:** 09, 10 · **REQ:** REQ-09–13/15/17/19/22.

- Universal profile editor, Generic Host, Hub/Bridge/Repeater, L3 Switch/SVI, fiber, console и поддержанные модули; admin/oper, DCE/DTE, PoE readiness, power cycle.
- STP/RSTP, EtherChannel/LACP/PAgP, VTP/DTP, CDP/LLDP, Port Security; протокольные события и состояния, router-on-a-stick/SVI inter-VLAN routing.
- Реалистичные L1 неисправности из R: delay/loss/bandwidth, power, link failure, duplex mismatch; остальное F. GUI/CLI настройки и diagnostics.
- Не включать неподтверждённые модели как отдельные полные эмуляторы.

**Приёмка:** TEST-SW-01–04, TEST-LINK-03, TEST-ROUTE-03, TEST-MODEL-03.

### 12 — IPv6 и расширенная маршрутизация

**Ветка:** stage/12-routing-ipv6 · **Зависимости:** 07, 08, 11 · **REQ:** REQ-16/17/22/24/25.

- IPv6, link-local, ICMPv6/NDP, SLAAC/route, MTU/fragment handling, DHCPv6 stateful/stateless; RIPv1/RIPng.
- OSPFv2/v3: adjacencies, LSAs/LSDB, SPF, areas в заявленном учебном объёме. EIGRP: neighbor, route update/metric и convergence; HSRP failover. DHCP relay.
- GUI/CLI/show/ping и соответствующие FIB/RIB viewers, test routing fallback. BGP/VRRP/GRE — не блокеры 1.0.

**Приёмка:** TEST-IP-02, TEST-ROUTE-04, TEST-ROUTE-05, TEST-SVC-02. Проверять control packets, таймеры и недоступность при изменении линка.

### 13 — Безопасность, дополнительные службы, клиенты

**Ветка:** stage/13-security-services · **Зависимости:** 06, 10, 11, 12 · **REQ:** REQ-18/19/22/24–30.

- NAT/PAT static/dynamic, stateful firewall, Zone-Based Firewall, DHCP snooping, DAI, AAA, remote SSH/Telnet, session expiry и policy order. Без реального I/O.
- DNS types/TTL/cache, TCP/UDP behavior, DHCP reservations, FTP/TFTP, HTTP/HTTPS (документированное учебное подмножество), SMTP/POP3, NTP, Syslog, RADIUS/TACACS+, SNMP; SSH/Telnet server.
- VFS player: import/export через native dialog, quotas, virtual user permissions, File Manager/Text Editor, FTP/TFTP/Email/SSH/Telnet clients. Обновить command reference, localized docs.
- Разделять substeps 13a security и 13b services, если независимы; интеграционная ветка и все сквозные тесты.

**Приёмка:** TEST-NAT-01/02, TEST-SEC-01/02, TEST-SVC-03–05, TEST-ISO-02/03. Каждый service получает запрос по виртуальной сети, имеет отрицательную проверку.

### 14 — Internet Gateway (базовый уникальный функционал)

**Ветка:** stage/14-internet-gateway · **Зависимости:** 04, 06, 10, 13 · **REQ:** REQ-30/34/35/48/50.

- Host I/O adapter и controlled endpoint PoC на macOS ARM64: исходящие TCP streams, UDP associations, DNS forwarding, flow table, bounded async queues и lifecycle.
- Обязательная route/ACL/NAT обработка до/после gateway. Explicit per-session opt-in, deny LAN/host, policy post-DNS, rate/flow/data quotas; no incoming port forwarding.
- Реальное время 1×; pause/simulation/close отключают соединения с предупреждением. Тест отсутствия новых LAN-клиентов и исходящих соединений в offline.
- Проверить контролируемым внешним endpoint, peer sees host egress, виртуальные IP не рекламируются на LAN. При отсутствии реального TLS клиента внешний HTTPS явно не поддерживается (без обхода сети). Никаких обещаний ICMP/IPv6 через gateway.

**Приёмка:** TEST-GW-01–05 + TEST-ISO-01; безопасность политики — hard blocker. Измерить ресурсы при множестве потоков, teardown, отмена.

### 15 — Wireless и IP-телефония

**Ветка:** stage/15-wifi-voip · **Зависимости:** 06, 11, 12, 13 · **REQ:** REQ-10–12/20/21/22/25/27/28.

- Laptop, Tablet/Smartphone, Printer/Generic Host профили, Wireless Router/AP, Cloud/Modem, wireless/phone/coax/USB только с документированными функциями; Wi-Fi virtual association, SSID, WPA/WPA2/WPA3 учебного уровня.
- IP phone, PC pass-through, PoE/power, voice VLAN, DHCP option 150, TFTP config, CME/SCCP/SIP, RTP и виртуальный звонок, IP Communicator.
- Позитивные и негативные сценарии: неверный пароль, несовпадение SSID, выключенный AP, не зарегистрированный телефон, отсутствие PoE/TFTP/DHCP option.

**Приёмка:** TEST-WIFI-01/02, TEST-VOIP-01/02, TEST-MODEL-03. Сценарий 2 IP-телефона через Switch и Router: номера, регистрация, установленный/завершённый звонок.

### 16 — Полноценный UX, режимы симуляции и диагностика

**Ветка:** stage/16-editor-simulation · **Зависимости:** 02, 03, 05, 11–15 · **REQ:** REQ-02–04/06/07/13/28/31/32/41/44/48.

- Docking, several project tabs/device windows, сохранение компоновки, layout, сетка, mini-map, groups, multi-select, align/distribute/copy, port/IP labels, exports PNG/SVG/PDF, поиск, clean presentation mode.
- Стандартный режим по умолчанию и Advanced toggle; не менять сетевую модель. Core Realtime/Simulation, pause/step/auto-speed/fast-forward/reset, event/pdu/OSI/Hex, capture, PCAP/PCAPNG, drop reasons, viewers.
- UI metrics/resources, diagnostics center, локальные логи, safe mode, complete RU/EN, доступные controls. Headless utility доработать до сценариев, сохранения и проверки.

**Приёмка:** TEST-UI-01–06, TEST-LOC-01, TEST-SIM-01–03, TEST-DIAG-01/02, TEST-EXPORT-01. Документация интерфейса не должна копировать Packet Tracer.

### 17 — Интеграция проверенного PKT, формат и Beta (G3)

**Ветка:** stage/17-compat-integration · **Зависимости:** 00, 03, 06–16 · **REQ:** REQ-37–42/50.

- Реализовать production совместимость только по подтверждённому G0: version detection, import preflight, map exact supported profiles/fields, loss report, safe export и отчёт совместимости.
- Все учебные схемы и эталонные версии проверить в оригинальном Packet Tracer по TESTING. Если ограничение стало шире, чем в Stage 00, исправить или повторно согласовать с пользователем.
- Migration/round-trip/rollback архивов, read-only unsupported version, проверки corruption. PKA/PKZ остаются G/F.
- Beta: собрать все L/R функции; подтвердить основную UX/Security и compatibility matrix. Не объявлять support 100% без фактических проверок.

**Приёмка:** TEST-PROJ-01–05, TEST-COMPAT-01–04, TEST-EXPORT-01; все релевантные LAB, smoke на целевом Packet Tracer преподавателя. Функции, неподтверждённые в версии целевого ПО, явно маркируются как unsupported/unknown.

### 18 — Release hardening, DMG, 1.0.0 (G4)

**Ветка:** stage/18-release-1.0 · **Зависимости:** 01–17 · **REQ:** REQ-01–52 в объёме L/R/G.

- Все обязательные тесты, repeated full labs, стрессы, 24-hour soak, concurrency/fault injection, fuzz parser/import, измерения памяти/CPU/FPS, 100/1000 устройств. Устранить блокеры и регрессии, не подгонять тесты.
- Recovery/atomic save при kill/fail, safe mode, многопроектность, sleep/wake, no internet, Gate 14 security. Подтвердить ARM64 бинарник без Rosetta и отсутствие обязательных сторонних сервисов.
- DMG содержащий .app, clean install/launch, ассоциация .cnl (если утверждено), release hashes/SBOM, Apache-2.0/NOTICE, changelog, README RU/EN, инструкция/сайтик GitHub Pages. Подписывать/notarize только с имеющимися credentials и разрешением; явно указать статус при отсутствии.
- Публиковать только после явного пользовательского указания/разрешения для публичного релиза. Подготовить релизную ветку/tag/v1.0.0, выпуск не равен фактическому выполнению теста.

**Приёмка:** G4 чеклист TESTING. Невыполненный PKT, цели производительности или платформенная проверка требуют отдельного решения пользователя, а не неявного снятия обязательности. При несовместимости честный статус локального продукта, не объявлять полную замену.

## 3. После 1.0: утверждённая расширенная дорожная карта

Точные версии назначаются после 1.0. Не переименовывать запланированный функционал в «отменённый». Ветка каждой стадии от уже проверенной базы.

| Стадия / ветка | Зависимости / REQ | Работа и критерий |
|---|---|---|
| 19 / stage/19-pro-editor | 16,18; REQ-05/13/33 | layers, clusters, physical rooms/racks, custom routing cables, templates, VLAN/routing/traffic overlays, screenshots, все remaining fault modes, deterministic snapshot/replay/rewind, advanced generator, validator. TEST-ADV-01/02: digest повторяется, UI режим не изменяет конфиг, history bounded. |
| 20 / stage/20-education | 18; REQ-42/43/40 | Activity Editor, instructions, locks, hints, scoring, random variants, behavior checks, local report, library and reset. Допустимое исследование PKA/PKZ и критериев; неизвестные/защищённые элементы не обходить. TEST-EDU-01, TEST-COMPAT-04. |
| 21 / stage/21-advanced-stack | 12,13,15,18; REQ-17/19/20/24/27–29 | BGP, VRRP, GRE, IPsec, WLC, дополнительные сервисы (IMAP, LDAP, VPN), ASA/Linux/Server Shell, VFS flash/nvram, batch/diff, extended Desktop/code editor/JS sandbox, advanced clients/diagnostics and resource simulation. TEST-ADV-03, protocol tests и documented capability matrix. |
| 22 / stage/22-hybrid-gateways | 14,18,19; REQ-36 | Host/LAN Gateway, opt-in port forwarding, separate firewall, interface choice where feasible, connection inspector, record/replay, offline mode; ICMP/v6 research with clear status. TEST-GW-06/07. |
| 23 / stage/23-automation | 18; REQ-45 | Rust/Python SDK, REST/WS, local auth, hooks/scripts sandbox, MCP server, versioned command/query and event schema. TEST-API-01/02. |
| 24 / stage/24-extensions | 18,19,23; REQ-07/47 | JSON/TOML extensions, Wasm runtime, Plugin SDK, manager, permissions, time/memory limits, safe mode, extra locale/RTL, themes/templates. TEST-PLUGIN-01/02, TEST-LOC-02. |
| 25 / stage/25-collaboration | 18,23; REQ-46 | Authoritative host of one shared project, authentication, TLS, roles, locks/conflicts, cursors/observer, reconnect/resync, shared simulation. TEST-COLLAB-01/02. Не реализовать tunnels между независимыми сетями или отдельный classroom как часть этой задачи. |
| 26 / stage/26-windows-linux | 18, platform abstractions; REQ-08/51 | Windows x86-64 build/installer, Linux x86-64 build/AppImage или DEB; wgpu backend, packaging/licensing, gateway policy, project cross-platform test, CI. TEST-PLAT-02. |

После 1.0 независимые стадии можно выполнять параллельно при соблюдении веток и правил integration. Не начинать расширения до стабилизации контрактов. Поддержка иных архитектур/платформ — отдельное согласование.

## 4. Карта трассировки (владение реализацией)

Тесты с префиксом LAB — реальные учебные сценарии. Общие критерии применяются на всех этапах. Повторяющиеся REQ в нескольких стадиях означают инкрементальное покрытие, а не дублированную реализацию.

| REQ | Основные стадии |
|---|---|
| REQ-01–03 | 01,02,16,18 |
| REQ-04–05 | 03,16,19 |
| REQ-06–08 | 02,05,16,18,24,26 |
| REQ-09–13 | 03,04,11,15,19 |
| REQ-14–16 | 01,04,07,09,11,12 |
| REQ-17–18 | 04,06–08,11–13,21 |
| REQ-19–21 | 10,11,13,15,21 |
| REQ-22–24 | 05–13,15,21 |
| REQ-25–30 | 06,07,12–15,21 |
| REQ-31–33 | 04,10,16,19 |
| REQ-34–36 | 14,22 |
| REQ-37–41 | 00,03,16,17,20 |
| REQ-42–43 | 06–10,17,20 |
| REQ-44–45 | 01,05,16,23 |
| REQ-46–47 | 03,24,25 |
| REQ-48–50 | 01–18 и повторно для F |
| REQ-51–52 | 01,18,26; Git/CI на всех этапах |

## 5. Definition of Done для каждого этапа

- Уточнены scope, REQ IDs, зависимости и ветка от нужной базы. Обновлена матрица покрытия; нет несанкционированных изменений требований.
- Код работает без заглушек; unsupported явно диагностируется. Все изменения ограничены этапом, соблюдены архитектура и licensing.
- Форматирование, clippy, unit/integration/e2e, build release, релевантный security/fuzz/perf/compatibility и все ранее реализованные LAB проходят. Протоколы имеют положительный и отрицательный сценарии.
- GUI-этап проверен на настоящем macOS ARM64 (или статус unverified/block, не закрывать платформенную приёмку по headless). Результаты измерений и окружение записаны.
- Нет критических/высоких блокирующих ошибок: crash, data loss, неверная изоляция, неправильные результаты обязательных лаб, молчаливые потери экспорта, регрессии.
- Документация синхронизирована, changelog/ADR/инструкции актуальны. Сохранены команды тестирования, логи/хэши/результаты, версия и известные ограничения.
- Один или несколько логичных коммитов, итог зафиксирован; integration branch при конфликте, повторить CI после merge. main остаётся рабочей. Публичный push/release — только с разрешением.
- При препятствии: статус BLOCKED с точной причиной и проверенным альтернативным путём. Не считать непроверенное «готовым», не отменять обязательный тест, не переписывать требования самостоятельно.

## 6. Шаблон отчёта этапа

```text
Stage: NN — title
Branch/base/commit:
Requirements: REQ-...
Planned scope / implemented scope:
Architecture decisions / ADR:
Tests: commands, total/pass/fail/skip + reasons
Lab IDs / compatibility versions and outcomes:
Target Mac/environment / performance metrics:
Known unsupported functions:
Risk/blocked items:
Integration result / merge commit:
Next eligible stage(s):
Status: PASS | BLOCKED | PARTIAL (owner approval required)
```
