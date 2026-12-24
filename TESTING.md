# CardBoard NetLab — тестирование и критерии приёмки

Редакция 1.0 проектной документации · 19.12.2026  
Связанные документы: [SPECIFICATION.md](SPECIFICATION.md), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [AGENTS.md](AGENTS.md).

Тесты в этом документе — обязательный план, **не отчёт об уже успешно пройденных проверках**. Карта основана на согласованных требованиях, содержании присланных DOCX и проверке отдельных скриншотов команд. Все проверки должны запускаться при реализации соответствующего этапа.

## 1. Принципы качества

Главный приоритет — стабильность и достоверность результатов, а не количество указанных функций. Успешный ping без реально обработанных кадров, «поддержка PKT» без открытия в оригинальном Packet Tracer, визуально работающая кнопка без реального эффекта или зелёный тест с подменённым движком считаются дефектами.

Для каждого протокола проверять корректное и некорректное взаимодействие, обработку тайм-аутов, отказов, переинициализацию и поддержку заявленного подмножества. UI нельзя тестировать только картинкой. Не считать headless тест проверкой работы Metal/GUI, а проверку одного файла — совместимостью всех версий формата.

| Уровень | Что проверяется |
|---|---|
| Unit | Parsers, codecs/checksums, IP arithmetic, state transitions, rules, IDs, timer ordering |
| Property | Сохранение инвариантов на случайных корректных/некорректных входах, round-trip codecs, маски, сортировка |
| Integration | Несколько реальных виртуальных устройств/протоколов, CLI-GUI, storage и восстановление |
| Headless scenario | Полные лабораторные работы через production engine, с seed, traces и assertions |
| UI / native E2E | Сборка схемы, окна, команды, работа на macOS ARM64, сохранение, accessibility/Retina |
| Protocol conformance | Поддерживаемые пакеты/состояния согласно документированному учебному профилю; эталонные PCAP/сценарии |
| Compatibility | Импорт/экспорт в оригинальный Packet Tracer той версии, которую заявляет матрица |
| Fuzz / security | Повреждённые пакеты, CLI, project archives, imports, isolation, gateways, VFS |
| Fault / recovery | Kill процесса при записи, disk full/permissions, конкурентные команды, disconnect, plugin failure |
| Performance / soak | Время запуска, кадры, память, ресурсы, 100/1000 устройств, 24 ч непрерывного теста |
| Release | Чистая установка DMG, binary architecture, no Rosetta, офлайн, локализация, regression suite |

## 2. Среда и автоматизация

- **Primary:** настоящий Mac Apple Silicon (записать точную модель, RAM, macOS build, CPU/GPU, дисплей/refresh, свободное место), ARM64 release build, Metal. Отключить ненужные фоновые задачи для benchmark, описать power state.
- Headless проверяется на доступных CI runners; macOS GUI и gateway/native packaging — отдельный реальный стенд. Windows/Linux — проверка переносимости headless где доступно; официальная поддержка только после Stage 26.
- Packet Tracer reference: точные доступные версии/OS, отдельный разрешённый стенд, собственные обезличенные fixtures. Если оригинальное приложение недоступно, тест отмечается UNVERIFIED/BLOCKED, не PASS.
- Все тесты локальной симуляции отключают внешний I/O. Gateway integration — отдельная opt-in suite с контролируемым endpoint, private test adapter и явным разрешением. Не полагаться на публичный DNS/сайты. Mock I/O допустим для isolated transport unit tests, но полное acceptance требует контролируемого реального соединения.
- Test seed, virtual clock и порядок событий фиксируются. Не использовать реальное sleep для протокольных таймеров; advance virtual time до определённого события или бюджета. Real-time тесты используют содержательные deadlines.
- Любой тест можно воспроизвести без последовательности ручных скрытых действий. Fixtures не содержат персональных данных/паролей автора практической и не включают чужие проприетарные ресурсы.
- При обнаружении регрессии сначала добавить минимальный failing test, затем исправить, повторить полностью затронутую подсистему и прежние лабораторные.

### 2.1 Команды стандартной CI (по мере реализации)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
# When configured: cargo deny check; cargo audit; targeted features and fuzz jobs
# macOS: cargo build --target aarch64-apple-darwin --release --locked
```

Команды дополнительных suites фиксируются после реализации harness, не указывать как уже существующие. Тесты с feature flags проверять в допустимых комбинациях. Известные skips имеют причину, владельца/срок пересмотра, не скрываются в отчёте. Не уменьшать покрытие ради зелёного CI.

## 3. Приёмка учебных работ: первоисточники и сценарии

Прочитаны отчёты пользователя «Ходанович П-5-24 Практическая работа 2.docx» — «... 8.docx», включая №6.5; отчёт №7 относится к VMware Fusion/Workstation. В ряде отчётов точные адреса и команды находятся на изображениях, а не в тексте. Ниже фиксируем наблюдаемые темы, количество схем/устройств и примеры извлечённых команд; дополнительно используем предлагаемые нейтральные машинно воспроизводимые адреса, **не выдавая их за точное содержание оригинального задания**. При разработке fixtures сверить оставшиеся параметры с оригинальными изображениями и доступными .pkt. Не публиковать сами отчёты, титульные страницы и изображения в Git.

| ID | Источник и обязательная функция | Этап / REQ |
|---|---|---|
| LAB-02 | №2: Server + 2 ПК + switch; DHCP start IP и max users, автоматические адреса, запросы PC↔PC и PC→Server | 06 / REQ-25/42 |
| LAB-03 | №3: Server + 2 ПК + switch; DNS записи, DHCP передаёт DNS; доступ по имени, браузер (в отчёте домен arbuz.com) | 06 / REQ-25/26/27/28/42 |
| LAB-04 | №4: Router + 5 ПК + switch; DHCP на роутере, настройка CLI, exclusions | 06 / REQ-22/25/42 |
| LAB-05A/B/C | №5: три схемы. Два роутера + два ПК; четыре роутера + два ПК; четыре роутера с дополнительной адресацией/подсетями. GUI static routes, DHCP | 07 / REQ-17/23/25/42 |
| LAB-06A/B/C/D/E | №6: RIPv2, GUI и CLI, DHCP exclusions. Два роутера + два ПК; четыре роутера + два ПК; четыре роутера с подсетями; отчёт содержит также схемы 4 и 5 | 08 / REQ-17/22/23/25/42 |
| LAB-065 | №6.5: ACL + CBAC, DHCP, TCP и ICMP inspection, верхняя сеть не инициирует обращение в нижнюю, нижняя сеть получает ответы | 10 / REQ-19/22/25/42 |
| — | №7: установка и настройка VMware Fusion/Workstation; вне объёма симулятора | N/A |
| LAB-08A/B | №8: первая — 2 коммутатора, 8 ПК, VLAN 2/3, Fa0/1 trunk, access Fa0/2–5; вторая — 2 коммутатора, 6 ПК, VLAN 10/20, trunk 10,20. Положительные и отрицательные ping | 09 / REQ-15/22/23/42 |
| LAB-085 | №8.5: два LAN 10.0.0.0/8 и 20.0.0.0/8, R0–R1 192.168.0.0/24, два DHCP-сервера, два ПК и два IP-телефона 6000/7000; вызов в обе стороны | 19 / REQ-25/42, TEST-VOIP-01 |

### 3.1 Общий протокол каждого LAB

1. Создать проект с фиксированным seed, профилями, портами, кабелями и адресацией; проверить типы и oper state.
2. Выполнить настройку строго через публичные App Commands/CLI (отдельный GUI-E2E воспроизводит действия в приложении), а не прямую запись runtime tables. Проверить синхронизацию GUI/CLI.
3. Продвинуть виртуальное время до завершения ожидаемого protocol convergence/timeout. Снять read model, Event List/PDU trace; assert пакеты/состояния и видимый результат.
4. Выполнить положительную и отрицательную проверку (сломать параметр или запретить запрос), затем восстановить настройку и повторить результат.
5. Сохранить CNL, закрыть, открыть, повторить проверку. Running/startup и виртуальные файлы не смешиваются. В offline mode результат одинаков при фиксированном seed.
6. В поддержанном объёме экспортировать PKT, открыть целевой версией Packet Tracer, проверить параметры и работу. До доказательства п.6 только UNVERIFIED/UNSUPPORTED, не считать совместимость пройденной.
7. Сохранить обезличенные fixture/configurations, assertions, hashes, лог/trace, результаты оригинальных проверок.

### 3.2 LAB-02 — DHCP Server

**Предлагаемая нейтральная схема:** S0 (192.168.10.2/24) — SW0 — PC0/PC1. DHCP pool start 192.168.10.10, max users 2, mask /24, DNS/gateway как поля. Настроить Server Services DHCP через GUI.

- PC0/PC1 включают DHCP → DISCOVER/OFFER/REQUEST/ACK, различные адреса .10/.11, одинаковая маска; leases соответствуют MAC. CMD ipconfig показывает адреса.
- Ping PC0→PC1 и PC0→S0 после ARP; в trace нет прямого доступа к чужому объекту.
- Подключить PC2: пул исчерпан, нет ACK/успешной аренды. Release PC0 → после предусмотренного моделью освобождения PC2 может получить освободившийся адрес. Остановка сервера → renew/новая аренда корректно не получается.
- Проверить excluded/reserved addresses, lease expiry, duplicate detection; IP не выдаётся вне диапазона. Сохранить/открыть.

### 3.3 LAB-03 — DNS + DHCP + HTTP

Использовать отдельную сеть 192.168.20.0/24, S0 .2, PC0/PC1 DHCP .10+. Запись lab.test → S0. Установить DNS .2 в DHCP. Для original fixture дополнительно сверить домены из отчёта, включая arbuz.com, но не отправлять обращения к реальному домену.

- ПК получает DNS, nslookup запрашивает виртуальный UDP DNS, ответ A .2; ping по имени и HTTP GET через браузер дают контент виртуального index.html.
- Заменить A на несуществующий IP: DNS успешен, HTTP неуспешен по сетевой причине; удалить запись: NXDOMAIN; выключить DNS: timeout.
- Прямой HTTP по IP работает при отключённом DNS, если маршрут/служба доступны. Остановить HTTP при рабочем DNS — отказ HTTP; проверить отдельные причины в trace.
- Изменить файл на сервере и обновить браузер: новый контент, не заранее подготовленная картинка.

### 3.4 LAB-04 — DHCP на Router

PC0…PC4 через SW0 к R0. Для независимого fixture сеть 10.10.0.0/24, router IP 10.10.0.1, DNS 10.10.0.2 (может быть указан отдельный виртуальный сервер). В исходном скриншоте отчёта видны пулы student/inet, network 10.0.0.0 255.0.0.0, default-router, dns-server, ip dhcp excluded-address. Сверить неоднозначные перекрывающиеся пулы при построении reference; для базового теста использовать один корректный пул, конфликт покрыть отрицательной проверкой.

```text
enable
configure terminal
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.0
 no shutdown
exit
ip dhcp excluded-address 10.10.0.1 10.10.0.9
ip dhcp pool student
 network 10.10.0.0 255.255.255.0
 default-router 10.10.0.1
 dns-server 10.10.0.2
exit
end
```

Проверить 5 непересекающихся аренд, маску/gateway/DNS и ping PC↔PC. Ошибочные формы default router и excluded-address вне правильного контекста (в оригинальном отчёте есть такие попытки) должны отвергаться с указанием места ошибки; конфигурация не изменяется. GUI и show ip dhcp binding/pool отражают результат; save/reload running/startup независимо.

### 3.5 LAB-05A/B/C — Static Routing

**А:** PC0 192.168.1.10/24 → R0 192.168.1.1 → транзит 10.0.0.0/30 (R0 .1, R1 .2) → R1 192.168.2.1 → PC1 192.168.2.10/24. DHCP на обоих роутерах допустим/включён по сценарию. Статические маршруты настроить GUI и CLI:

```text
R0(config)# ip route 192.168.2.0 255.255.255.0 10.0.0.2
R1(config)# ip route 192.168.1.0 255.255.255.0 10.0.0.1
```

Проверить ping в обе стороны, TTL decrement/tracert, route table. Удалить обратный маршрут → echo request достигает назначения, ответ не возвращается. Восстановить маршрут → успешный ping.

**B:** 4 роутера и 2 ПК; основной транзитный Router с несколькими линками, один альтернативный путь или дополнительная branch network, все статические маршруты прописаны для обоих направлений. Указанная топология соответствует задаче о нескольких маршрутизаторах, конкретную схему сверить с рис.14–24. Проверить, что адрес next-hop относится к достижимому линку, longest-prefix/default выбор.

**C:** отдельная схема 4 роутера + 2 ПК, разные маски подсетей (например /26, /27 и /30 транзиты); сверить рис.25–31. Проверить результат на каждом hop, более специфичный маршрут/отсутствие маршрута; отключение промежуточного порта даёт drop, после восстановления связь возвращается. Все три схемы должны храниться отдельными fixtures.

### 3.6 LAB-06A/B/C/D/E — RIP

Реализовать учебные схемы документа как самостоятельные fixtures. A — 2 маршрутизатора; B — 4; C — 4 с разбитыми подсетями. D/E — дополнительные схемы, указанные в рис.26–29, сверить изображения перед фиксацией exact reference. Использовать нейтральные /24 LAN и /30 links для детерминированных synthetic variants; не выдавать их за оригинальную адресацию.

- Включить RIPv2 (router rip / version 2 / network / no auto-summary при необходимости), адреса портов, DHCP с exclusions. Убедиться, что маршруты не прописаны статически вместо RIP.
- До обмена маршрут отсутствует; после получения обновления проверяются next-hop, metric и origin RIP, ping и trace между сетями.
- Выключить одну сторону транзита, дождаться update/invalid timer и проверить withdrawal/недоступность или альтернативный маршрут, если есть. Восстановить и дождаться convergence. Проверить, что фильтр событий не выключает RIP.
- Отдельно создать неблагоприятную топологию для split horizon/poisoned route, route metric limit; не допускать бесконечной очереди. Сравнить пять схем и повторить после save/reopen.

### 3.7 LAB-065 — ACL и CBAC

В отчёте показаны две сети, два ISR4331 и коммутатор; на Router настраивались inspect для TCP и ICMP, ACL OUTSIDE_IN с запретом входа в 192.168.1.0/24 и разрешением прочих IP, применение по интерфейсам. Верхняя сеть не смогла выполнить ping до нижней, нижняя успешно ping до верхней. Публично выглядящие адреса из исходного задания моделировать только внутри изолированной сети; в тестовом варианте использовать 192.0.2.0/24 как внешний учебный сегмент, внутренний 192.168.1.0/24 и /30 transit.

```text
ip inspect name traffic tcp
ip inspect name traffic icmp
interface GigabitEthernet0/0/0
 ip inspect traffic in
exit
ip access-list extended OUTSIDE_IN
 deny ip any 192.168.1.0 0.0.0.255
 permit ip any any
exit
interface GigabitEthernet0/0/1
 ip access-group OUTSIDE_IN in
exit
```

Привязку inside/outside интерфейсов доказать по маршрутам и оригинальному рисунку, не просто скопировать имена при другой топологии.

- DHCP выдаёт корректные адреса, обе сети имеют корректные маршруты.
- Inside→Outside TCP connect: SYN/SYN-ACK/ACK, обратный трафик разрешён динамическим состоянием на инспектирующей стороне. Запрос HTTP получает ответ. Outside→Inside новый TCP connect с другой 5-tuple запрещён; не выдавать ответ только потому, что внутренний хост раньше инициировал трафик.
- Inside→Outside ICMP echo получает reply; unsolicited Outside→Inside echo блокируется. Drop event содержит ACL, direction, interface, rule; входящий запрет нельзя объяснить отсутствующим маршрутом.
- Закрыть TCP/дождаться timeout, проверить удаление inspection session и блокировку нового обратного трафика. Удалить inspection — ранее разрешённый ответ блокируется при сохранённой ACL. Восстановить и сохранить конфигурацию.
- Проверить named ACL order, wildcard, show access-lists и show ip inspect sessions, invalid command atomicity.

### 3.8 LAB-08A/B — VLAN

**A.** Два L2 switches, с каждой стороны четыре ПК, Fa0/1 trunk, Fa0/2–3 VLAN 2, Fa0/4–5 VLAN 3 (по отчёту). Для synthetic fixture использовать ПК в VLAN 2 и 3 с одной IP-подсетью, но уникальными IP, чтобы доказать именно L2 изоляцию, а не отсутствие маршрута.

```text
vlan 2
 name two
exit
vlan 3
 name three
exit
interface FastEthernet0/2
 switchport mode access
 switchport access vlan 2
exit
interface FastEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan add 2
 switchport trunk allowed vlan add 3
exit
```

Проверить клиент↔клиент внутри VLAN на каждом коммутаторе и через trunk; cross-VLAN ARP/ICMP не передаётся, table per VLAN. Удалить VLAN 3 из allowed list — только VLAN 3 через trunk ломается, VLAN 2 работает; вернуть.

**B.** Сверено с предоставленной методичкой ПР8, 24.12.2026: два коммутатора, по три ПК (на каждой стороне два в VLAN 10 и один в VLAN 20), trunk 10,20. Все шесть ПК в одной учебной /8 сети, что проверяет именно VLAN-изоляцию. Fixture `practicals/PR8-VLAN10-20.cnl`. Для 1.0 дополнительно inter-VLAN routing через router-on-a-stick/SVI как TEST-ROUTE-03 (не изменяет исходное требование изоляции).

### 3.9 LAB-085 — IP-телефония

По схеме `8.5.docx`: два LAN с независимыми серверами DHCP, два маршрутизатора, два коммутатора, два ПК и телефоны 6000/7000. Используем NetLab Router вместо 2811: LAN G0/0, transit G0/1. Настроить статические маршруты, CME/dial-peer, DHCP option 150. Проверить четыре DORA/ACK, ping PC↔PC, звонки 6000→7000 и 7000→6000, answer, media pulse и hangup; без обратимой конфигурации маршрута звонок должен завершиться отказом. Повторить после CNL save/reopen. `apps/desktop/examples/stage19_pr85.rs`, `practicals/PR8.5-IP-Telephony.cnl`. Реальная SIP/SCCP/RTP совместимость не заявляется.

## 4. Реестр обязательных автоматических и ручных тестов

Номера ниже соответствуют ROADMAP. Каждый тест реализуется как один или набор кейсов. На стадии проверяются относящиеся к ней свойства; более глубокие R/F варианты добавляются на следующих стадиях. В отчёте перечислить реальные тестовые имена, результат и связь с ID.

### 4.1 Ядро, topology, physical, протоколы

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-ENG-01 | Scheduler order: same tick, two owners, cancellation, timer expiry, overflow | stable ordering, отсутствие просроченного события после удаления, controlled error |
| TEST-ENG-02 | Same seed / inputs два headless запуска | одинаковый trace canonical digest и state digest в offline |
| TEST-ENG-03 | Zero-time reschedule, queue flood, remove while in flight | budget exceeded -> paused/diag, bounded memory, не crash |
| TEST-MODEL-01 | IDs, invalid/duplicate links, foreign port, delete/copy | typed validation, stable IDs on rename, new IDs on copy, нет dangling refs |
| TEST-MODEL-02 | Independent projects, undo/redo, config update while saving | корректные revisions, state isolation, redo consistent |
| TEST-MODEL-03 | Profile validation, aliases, modules & power, incompatible ports/profile changes | capability errors, no silent data loss; профиль реально влияет на behavior |
| TEST-LINK-01 | Link up/down, shutdown, bad cable, DCE no clock, power | oper status derived, packet drop + reason, корректный автоматический кабель |
| TEST-LINK-02 | MTU, speed/duplex, counters, TX/RX queues | корректные sizes/errors/counters и propagation, не fake state |
| TEST-LINK-03 | Seeded loss/delay, bandwidth, mismatch, link flap/power | воспроизводимые потери/время, деградация связи, bounded queue |
| TEST-ETH-01 | MAC learn/age, unknown unicast, broadcast, learned forwarding | ingress not flooded back; learning/aging; trace egress |
| TEST-ETH-02 | Ethernet parsing, malformed FCS/length, wrong destination | reject/drop appropriate, parsers not panic |
| TEST-IP-01 | IPv4 masks/subnet/ARP/ICMP, duplicate IP, gateway wrong, TTL | correct neighbor resolution, no_route/timeout/TTL errors |
| TEST-IP-02 | IPv6 link-local/NDP/SLAAC/ICMPv6/MTU and route | correct address/neighbor, v6 errors, no IPv4 fallback pretending IPv6 |
| TEST-TCP-01 | UDP datagram; TCP handshake/sequence/ACK/retry/FIN/RST/loss/timeout | correct FSM and payload, no delivery without path |
| TEST-VLAN-01 | access/trunk tags, allowed/native VLAN, broadcast and MAC per VLAN | positive same VLAN, negative different VLAN and pruned tag |
| TEST-VLAN-02 | change mode/native/allowed and transient events; status/query | changes propagate, tagged/untagged semantics documented, no silent leak |
| TEST-SW-01 | L2 loop + STP/RSTP, root/path, link remove | blocked path, re-converges, no broadcast explosion |
| TEST-SW-02 | EtherChannel + LACP/PAgP, mismatch/link removal | valid bundle, invalid negotiation not accepted, surviving link works |
| TEST-SW-03 | VTP/DTP/CDP/LLDP control frames and capability states | observable protocol messages, correct neighbors/trunk behavior |
| TEST-SW-04 | Port Security secure MAC, violation, recovery | policy enforced; counters/violation state |
| TEST-ROUTE-01 | static/connected/default, longest prefix, wrong next-hop | correct RIB/FIB/data path, no false delivery |
| TEST-ROUTE-02 | return path, TTL/traceroute, route removal | per-hop evidence, negative/positive as configured |
| TEST-ROUTE-03 | router-on-a-stick and SVI; inter-VLAN routing with ACL | works via router, isolated without routing, ACL enforced |
| TEST-ROUTE-04 | OSPFv2/v3 adjacent/LSDB/SPF; EIGRP updates; route withdrawal | real control-plane frames, convergence, expected route/FIB |
| TEST-ROUTE-05 | RIPv1/RIPng, HSRP failover, DHCP relay | timers/learned routes, virtual gateway failover, relay scope |
| TEST-RIP-01 | RIPv2 update/metric, split horizon and prefix mask | learned routes, actual RIP messages, correct metrics |
| TEST-RIP-02 | loss/poison/expiry/alternative path, no static rescue | convergence and failure behavior, bounded runtime |

### 4.2 CLI, Services, Security, Applications

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-CLI-01 | Commands, aliases, modes, case, positions, ?, TAB, ambiguous prefix | правильное дерево; unknown/error without mutation; exact supported command matrix |
| TEST-CLI-02 | GUI↔CLI address/VLAN/DHCP/route changes, show output | один typed config/read model, immediate coherent revision |
| TEST-CLI-03 | running/startup, copy/write, reload, console/SSH/Telnet sessions | startup survives; independent mode/history, network path auth, denied invalid access |
| TEST-CLI-04 | malformed batch, import preflight, export/reimport/diff | diagnostics per line, atomic rollback; stable config canonical form |
| TEST-DHCP-01 | Server/router DORA, pool start/max, exclusions, reservations, gateway/DNS/option150 | unique lease, only usable addresses in pool, options visible |
| TEST-DHCP-02 | exhaustion, lease timers, renew/release, conflicts, server off, relay | correct failure/cleanup, no host DHCP |
| TEST-DNS-01 | A, NXDOMAIN, TTL/cache, DNS off; R AAAA/CNAME/MX/PTR/NS/TXT | response over virtual socket, no physical DNS bypass |
| TEST-SVC-01 | HTTP dynamic file change/status, service off, blocked DNS/route | virtual browser reflects response, no host loading |
| TEST-SVC-02 | DHCPv6 stateful/stateless; DHCP relay, address renewal | correct scope/options; no host configuration changes |
| TEST-SVC-03 | FTP auth/read/write, TFTP transfer & missing file, HTTP/HTTPS supported profile | byte equality, errors/no success when unavailable; virtual files scoped |
| TEST-SVC-04 | SMTP/POP3 delivery and rejection, NTP, Syslog | verifiable mail/clock/log via virtual network |
| TEST-SVC-05 | RADIUS/TACACS+/AAA, SNMP, SSH/Telnet | auth denied/allowed, counters and messages, service binds virtual only |
| TEST-ACL-01 | standard/extended/numbered/named, wildcard, in/out, rule order, implicit deny | exactly matching rule/counter; no accidental allow |
| TEST-CBAC-01 | LAB-065 TCP + ICMP inspection and reverse flow | reply permitted only when matching state; unsolicited flow denied |
| TEST-CBAC-02 | session expiry/close, changed interface/policy, non-matching tuple | no stale permit, deterministic expiry; drop reason |
| TEST-NAT-01 | static/dynamic NAT/PAT, distinct tuples/ports, return routing | translations/counters, correct checksums, isolation |
| TEST-NAT-02 | NAT exhaustion, collision, expired entries, blocked ACL | explicit failure, cleanup, no host traffic |
| TEST-SEC-01 | ZBF/stateful policy, interface roles, unsolicited inbound | only allowed/established traffic, state bounded |
| TEST-SEC-02 | DHCP snooping untrusted vs trusted; DAI binding mismatch | correct frames blocked; legitimate hydration/renew works |
| TEST-WIFI-01 | SSID/auth correct/incorrect, association + DHCP/ping | only permitted clients join, real virtual packets |
| TEST-WIFI-02 | AP off, radio departure, re-association, separate networks | session/link state, deny cross network without route |
| TEST-VOIP-01 | Two phones, PoE, voice VLAN, DHCP option150/TFTP, register, numbers | dial + ringing + connect + virtual RTP + hangup trace |
| TEST-VOIP-02 | bad number, unregistered, PoE/TFTP/DHCP failure, route blocked | no successful call, specific reason |

### 4.3 UI, storage, simulator/diagnostic, export

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-UI-01 | Native launch, Retina, resize, keyboard/trackpad, fullscreen/theme | correctly rendered and responsive, no untranslated key or clipping |
| TEST-UI-02 | Dock, separate windows, project tabs, layout restore | project-specific UI, no config loss, safe closure |
| TEST-UI-03 | Add/copy/delete, connect, zoom/pan, undo/redo | actual model mutations; cancel no mutation |
| TEST-UI-04 | Device GUI config and CLI + desktop interactions | visible result reflects engine; no frozen UI |
| TEST-UI-05 | grid, multiselect, align, distribute, groups, minimap, labels, search | correct geometry, changes saved, no broken links |
| TEST-UI-06 | Advanced toggle, export/presentation, edit while sim active | standard default, config digest unchanged by toggle; responsive |
| TEST-LOC-01 | RU/EN key parity, switch live, CLI intact, Unicode/font/long labels | no missing official translations, no restart, command syntax unchanged |
| TEST-LOC-02 | F language packs, fallback, RTL & invalid pack | sandbox validation, missing keys fall back, no crash |
| TEST-PROJ-01 | save/open/edit/close round-trip, manifest/profile/files | canonical equivalent persistent state; previously valid config intact |
| TEST-PROJ-02 | autosave dirty revision, concurrent save/edit | dirty not falsely cleared; valid recovery generation |
| TEST-PROJ-03 | injected write/rename fail, disk full, process kill at each phase | previous file readable; recovery prompt + valid versions |
| TEST-PROJ-04 | zip slip, huge archive, invalid JSON/version/references, duplicates | limits/structured error without mutation; no write outside target |
| TEST-PROJ-05 | supported migration, new-version read-only, unknown required fields | old source retained; no silent lost data; explicit diagnostic |
| TEST-SIM-01 | Realtime / pause / exact step, virtual time, event filters | no time advance while paused, filter display only, state deterministic |
| TEST-SIM-02 | timescale/fast-forward/reset, project isolation | same virtual outcome, reset retains config, per-project timing |
| TEST-SIM-03 | PDU inbound/outbound, hex vs packet bytes, PCAP/PCAPNG | expected headers/actual capture bytes readable by independent analyzer |
| TEST-DIAG-01 | drop reason at each failing stage, trace paths | actual device/interface/rule, never unsupported success |
| TEST-DIAG-02 | metrics, bounded log/list, capture limits, safe mode | accurate counters, clear truncation, no memory blowup |
| TEST-EXPORT-01 | PNG/SVG/PDF labels & coordinates, conf text, JSON topology | legible and faithful output, exported conf reimports within scope |

### 4.4 Isolation and real gateway

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-ISO-01 | Open project, DHCP/DNS/HTTP, CMD, API disabled, gateway disabled | no host socket/port or route/DNS modifications; offline all local labs |
| TEST-ISO-02 | two projects identical LAN/IP/ports, VFS traversal/host paths | independent traffic/files; no cross-project/host access |
| TEST-ISO-03 | malicious virtual HTML/code/CLI settings and file import | no OS shell, host FS/network access, no secrets in logs |
| TEST-GW-01 | disabled/explicit enable, imported saved-enabled flag | no connection until current consent; disable closes flows |
| TEST-GW-02 | allowed TCP/UDP/DNS to controlled endpoint | payload delivered and return path; peer sees host egress, no new physical LAN client |
| TEST-GW-03 | virtual ACL/NAT deny/allow, route missing | denied packet creates no real socket; returned data follows virtual path |
| TEST-GW-04 | private/loopback/link-local/host interfaces/special IP, DNS rebinding/redirects and VPN route change | denied after resolution and before connection, fail closed. No LAN/host contact |
| TEST-GW-05 | pause/switch modes, close project, timeout, rate/flow limits, offline/resume | warning/close/cancel, no stale sockets, bounded buffers, correct errors |
| TEST-GW-06 | F port forwarding/Host/LAN scope and bind policy | explicit consent, access only allowed destinations/ports, revocation effective |
| TEST-GW-07 | F capture/replay external data and offlining | recorded trace with consent/limits; replay no host I/O, missing content explicit |

Gateway tests on a real Mac should collect evidence from controlled listener, socket table and physical network with user permission, minimised logs. A local test adapter may deliberately route to test listener; that path is not a production permission bypass. Production private-address deny requires a separate negative test.

### 4.5 Compatibility (critical gate)

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-COMPAT-01 | PT→CNL import: reference file per exact version; topology, model/profile names/ports, links, power, config, services, coordinates | all advertised mappings preserved; unsupported reported; actual lab network works |
| TEST-COMPAT-02 | CNL→PT export, open in original PT on target version, save/reopen, verify network | PT opens without format error; settings + positive/negative traffic tests preserved; real version evidence |
| TEST-COMPAT-03 | PT→CNL→modify→PT→CNL round-trip; loss report preflight incl. Internet Gateway | known fields stable; loss reported before export; no fake PKT success |
| TEST-COMPAT-04 | different versions/unknown or malformed PKT/PKA/PKZ; guarded activity data | unsupported/partial correctly labelled; no protections bypass, no arbitrary execution, unchanged source |

Matrix template:

| Source format and exact version | Target exact version | Feature / fixture ID | Import | Export | Working PT open/behavior evidence | Notes |
|---|---|---|---|---|---|---|
| PKT (TBD) | PT (TBD) | 2 PC + switch | Unknown | Unknown | None yet | Stage 00 |
| PKT (TBD) | PT (TBD) | DHCP/VLAN/ACL etc. | Unknown | Unknown | None yet | Separate rows per feature |
| PKA/PKZ (TBD) | PT (TBD) | Rubric/package | Unknown | Unknown | None yet | Investigation/F |

Status: PASS only for actual verified function + version; PARTIAL, UNSUPPORTED, UNKNOWN, BLOCKED elsewhere. Only PASS can be advertised as supported. A conversion that opens in PT but loses VLAN/ACL/DHCP or fails lab test is not a pass. Do not copy vendor code or distribute disallowed fixtures.

### 4.6 Future release tests

| ID | Проверка | Ожидаемый результат |
|---|---|---|
| TEST-ADV-01 | Layers/clusters/templates/physical layout/overlays/faults | view changes not config; templates validate ID, links; faults observed |
| TEST-ADV-02 | checkpoint, rewind/replay, seed, snapshots and bounded historical buffer | identical digest offline; old snapshots bounded; explicit unsupported external state |
| TEST-ADV-03 | BGP/VRRP/GRE/IPsec/WLC, ASA/Linux/Server Shell, advanced services/JS/VFS | protocol-specific positive/negative and no host escape, capabilities documented separately |
| TEST-EDU-01 | initial topology, rubric, hints, locks/reset/score, alternate correct solution | behavior-based correct scoring, no hidden execution; locks enforced in scoped app model |
| TEST-API-01 | CLI/headless/SDK/REST/WS/MCP same command; invalid revision/auth | identical state, idempotency, disabled default, precise errors |
| TEST-API-02 | scripts/hooks quotas, attempts FS/network or gateway enable | denied outside grants; cancellation and errors, no uncontrolled host actions |
| TEST-PLUGIN-01 | valid/invalid manifest version, profiles/locales and WASM permissions | compatible only, explicit consent, no unknown native code loading |
| TEST-PLUGIN-02 | WASM trap/infinite loop/excess memory/plugin missing | bounded execution, safe stop/recovery and unchanged saved data |
| TEST-COLLAB-01 | peers concurrent edit, role/lock conflict, stale revision, shared sim | one authoritative revision, clear rejection/resync, no lost config |
| TEST-COLLAB-02 | disconnect/rejoin, malicious frames, auth and gateway attempts | safe recovery, no unauthorized changes/external enable |
| TEST-PLAT-01 | native Mac target, Metal, file dialogs, DMG clean install, sleep/wake | ARM64, no Rosetta, no background crash, working file associations if configured |
| TEST-PLAT-02 | F Windows/Linux release builds and cross-platform CNL round-trip | equivalent project and network run; platform gateway policy tested |
| TEST-CI-01 | fmt/clippy/tests/build, dependency licenses and audits | reproducible locked build, no unapproved critical dependency issue |

## 5. Fuzz, property, fault injection, resource limits

**Targets:** packet parsing (Ethernet/IP/TCP/UDP/ARP/DNS/DHCP), CLI tokens/grammar/ranges, profiles JSON/TOML, archive/manifest/paths, Cisco importer where allowed, configs, messages from future plugin/API/collaboration. Use small seed corpus + mutation. For parser properties: no panic, no out-of-range, no infinite loop, parse/serialize expected supported inputs, no memory amplification beyond quotas. Every crash minimized and added as fixture; protect proprietary/PII corpus from repo.

Fault injection plan: disk full/permission, kill during each save phase, invalid device/port after pending timer, worker stalls, queue limits, import mid-cancellation, GUI resize/close while saving, gateway host socket failure, sleep/wake, plugin trap when implemented. For each, outcome explicit failure and preserved prior state. Test with deterministic failure injection then real OS kill for save/recovery.

Security acceptance: no silent external access, no traversal/symlink overwrite, no physical listeners before opt-in, no shell execution from virtual devices, no secret logging. No feature can lower permissions for convenience. Public release blocker for critical/high relevant security issues.

## 6. Performance benchmarks: reproducible target measurements

Targets are preliminary, to be ratified with actual results and hardware. Report median and p95/p99 where meaningful, raw sample count, exact build/fixture, OS, memory, CPU/GPU, thermal/power conditions. No undocumented targeted optimizations that change packet semantics.

| ID | Scenario / procedure | Provisional 1.0 target |
|---|---|---|
| PERF-01 | Cold launch release app after fully terminated, 10 runs, record time from invocation until usable blank canvas; distinguish cold OS cache vs ordinary relaunch | ≤2 s median goal, report p95 |
| PERF-02 | Blank project idle, 60s settle, sample resident memory and process descendants | ≤150 MiB resident memory goal; report peak and steady |
| PERF-03 | 100 devices, mixed routers/switches/hosts/services, drag/zoom and edit while realtime traffic; native display measure frame time over 60s | ~60 FPS on target Mac, p95 frame time around 16.7 ms at 60 Hz; report drops/input latency |
| PERF-04 | 1000 devices synthetic valid segmented topology, bounded traffic and control-plane load, alter link + save/open; record completion/time/memory, scheduler backlog and convergence | no crash, no unbounded growth, usable UI; define packet/event load and RAM budget on actual Mac before final acceptance |
| PERF-05 | Capture history at configured event/byte quota, busy link and queue saturation | bounded memory, explicit dropped telemetry count, engine pause/backpressure not silent fake success |
| PERF-06 | Repeated 50 open/close project and 1000 topology mutations; compare warmed memory and resources | no retained projects/file handles/sockets; trend stable within agreed measured tolerance |
| PERF-07 | 24h soak release build: representative 10–100 device topology, recurring DHCP/DNS/HTTP/ping/routing changes, periodic save/open/recovery checks, resource samples | 0 unhandled crashes, deadlocks, corrupted saves, unexpected external I/O or steadily increasing unbounded memory |
| PERF-08 | Dirty changes periodically autosaved, timed recovery after kill/restart | default 30 s autosave when dirty, last valid autosave restored; no overwrite of source |
| PERF-09 | Gateway controlled load, many TCP/UDP flows up to configured limit, teardown, repeated closures | resource caps enforced; all flow resources reclaimed; no disabled-mode sockets |

Benchmark datasets must be committed as reproducible generators/neutral fixtures. Freeze exact packet-rate, topology, traffic mix, event budget before comparison; rerun three comparable runs for suspected regression. Proposed trigger: >10% median regression in same environment (or >20% p95) requires investigation and recorded justification before merge, not automatic tolerance for crashes/data loss. If a hardware baseline cannot be measured, gate remains unverified. Any lowering of agreed targets requires user approval.

## 7. Release gate and severity

| Severity | Example | Policy |
|---|---|---|
| P0 critical | crash, data loss/corruption, host network escape, arbitrary host execution, untrusted import damages files | block, fix/retest; no release |
| P1 high | wrong simulation result in mandatory lab, UI freeze, lost config, unsuccessful verified PKT advertised, major security error | block stage/release until fixed |
| P2 medium | intermittent minor UX issue, performance target shortfall without correctness loss, unsupported edge case outside tested subset | document, fix or get explicit decision for deferral |
| P3 low | cosmetic issue, nonessential improvement | track; may defer transparently |

**G4 checklist** (must record evidence for each):

- [ ] All L/R requirements mapped to implemented, tested stories and passing tests; G requirements have confirmed matrix/owner decisions.
- [ ] All LAB-02/03/04/05A–C/06A–E/065/08A–B pass, including negative tests, save/reopen.
- [ ] Original PT checks for claimed versions/support; no hidden compatibility losses.
- [ ] CLI/GUI and virtual services demonstrably share model; no protocol bypass.
- [ ] Offline isolation and gateway policy verified, negative tests included.
- [ ] Native Mac ARM64 UI & packaging verified; fresh install of actual DMG; offline use.
- [ ] Fuzz, recovery/fault, stress and 24h soak results attached.
- [ ] Performance goals measured and passed or explicit approved deviation; no P0/P1.
- [ ] RU/EN complete; changelog, documentation, LICENSE/NOTICE, dependencies and security audit.
- [ ] All relevant CI results and hashes/commits recorded; backups/release notes prepared. No unsupported claims.

## 8. Reporting and traceability

For every test log: Test ID, real command/test name, requirement, build commit, OS/device, seed, project hash, expected vs actual, status (PASS/FAIL/BLOCKED/SKIP/UNVERIFIED), duration, link to local artefact or safe fixture evidence. For PKT include both versions, screenshot or textual result of original app and checks on routing/services; for native UI include platform evidence. A failed test is not removed or weakened; fix or obtain scope change approval. Regression list grows with each bug and newly submitted practical work.
