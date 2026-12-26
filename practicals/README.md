# Практические работы №8 и №8.5 / NetLab

Открыть через **File → Open…** / **Файл → Открыть…**. Это собственные редактируемые CNL-проекты NetLab, не PKT.

| Файл | Схема |
|---|---|
| `PR8-VLAN2-3.cnl` | 2 коммутатора 2960, 8 ПК, VLAN 2/3, Fa0/1 trunk, Fa0/2–5 access |
| `PR8-VLAN10-20.cnl` | 2 коммутатора, 6 ПК, VLAN 10/20, trunk 10,20 |
| `PR8.5-IP-Telephony.cnl` | 2 маршрутизатора, 2 DHCP-сервера, 2 коммутатора, 2 ПК и телефоны 6000/7000 |

**ПР8:** откройте ПК двойным щелчком → Desktop → Command Prompt; введите `ipconfig` и `ping` соседнего ПК. В первой схеме PC0–3 имеют адреса 10.0.0.1–4/8 в VLAN 2; PC4–7 — 10.0.0.5–8/8 в VLAN 3. Связь внутри VLAN есть, между VLAN без маршрутизатора нет. Во второй схеме PC0/1/3/4 — VLAN 10, PC2/5 — VLAN 20. Имена портов соответствуют образцу (`FastEthernet0/1`–`0/5`).

**ПР8.5:** на обоих ПК Desktop → IP Configuration → Automatic (DHCP) → Request IPv4 (или `ipconfig /renew`). Сети 10.0.0.0/8 и 20.0.0.0/8, шлюзы *.0.0.2, серверы *.0.0.1, транзит 192.168.0.0/24. Роутеры универсальные NetLab (`GigabitEthernet0/0` — LAN, `GigabitEthernet0/1` — transit), аналог 2811 из методички; `show running-config` показывает CME и dial-peer. Откройте оба телефона — они автоматически запрашивают адрес и регистрируются по option 150. Наберите 6000 или 7000, нажмите Dial, на другом Answer; Send test packet проверяет виртуальный медиапакет, Hang up завершает связь.

Воспроизвести тесты и заново получить файлы в **новой** папке:

```sh
cargo test --offline --locked -p netlab-desktop --example stage19_pr8 --example stage19_pr85
cargo run --offline --locked -p netlab-desktop --example stage19_pr8 -- /tmp/netlab-pr8-new
cargo run --offline --locked -p netlab-desktop --example stage19_pr85 -- /tmp/netlab-pr8-new/PR8.5-IP-Telephony.cnl
```

Тесты включают положительную и отрицательную доступность, сохранение/открытие, удаление VLAN из trunk, независимые DHCP, оба направления вызова, медиапакеты и отсутствие маршрута. Аренды и вызовы не сохраняются как статические данные.

## Дополнительные схемы

- **PR8.5-IP-Telephony-2811.cnl** — вариант той же практической с учебными 2811 и физическими FastEthernet. После открытия работающие телефоны с DHCP/option 150 автоматически получают адреса и регистрируются; откройте любой телефон для набора номера.
- **WAN-OptIn.cnl** — ПК 10.0.0.10/24, WAN-Router и Internet Cloud, статический маршрут по умолчанию и виртуальный PAT. Открытие файла не включает реальный Интернет и не отправляет запросов. Router → Config → WAN / Internet: проверьте параметры и при необходимости явно разрешите текущий сеанс. PC → Desktop → Browser → Real WAN: явные HTTP/HTTPS/DNS-запросы. Поддерживается системный маршрут macOS, в том числе VPN; разрешение действует только на текущий сеанс.

### Multi-resource HTTP

`HTTP-Multi-Asset.cnl`: open Browser-PC → Desktop → Web Browser, visit `http://192.168.50.20/`. The page loads linked CSS, PNG and optional WAV playback through the virtual LAN; follow the second-page link. HTTP-Server → Services → HTTP shows the five original files. Use Save As for personal edits.
