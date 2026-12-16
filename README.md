# Dementia Panel — Официальный каталог плагинов

Публичный репозиторий официальных плагинов для [Dementia Panel](https://github.com/ghostoftheeleven/dementia-panel).

Панель подключена к этому репозиторию по постоянной ссылке:

```
https://raw.githubusercontent.com/ghostoftheeleven/dementia-plugins/main/catalog.json
```

Обновления `catalog.json` и плагинов подтягиваются в панели через **Каталог плагинов → Репозитории → Обновить** (и автоматически раз в 6 часов) **без обновления самой панели**. Все официальные runtime-плагины работают на **Plugin SDK v5**: объявляют минимально необходимый список `permissions`, предоставляют дашборд-виджеты для экрана серверов и закрепляют Docker-образы по SHA-256 digest.

---

## Состав каталога

### Runtime-плагины (Plugin SDK v5)

- **AmneziaWG** (`amneziawg`) — VPN-ноды AmneziaWG 1.x / 3.x, параметры обфускации, диагностика, подписки (Incy, Hiddify / sing-box, mihomo), мосты и партнёры. Виджет: статус онлайн/офлайн нод.
- **VLESS Reality** (`vless-reality`) — VPN-ноды Xray VLESS + Reality (TCP / XHTTP, вход через Cloudflare CDN), подбор и мониторинг здоровья SNI, безопасный откат при сбое развёртывания, поддержка **amd64 и arm64**. Виджет: статус нод и здоровья SNI.
- **Сирена** (`sirena`) — мини-SIEM и мониторинг безопасности Linux-нод (SSH, `auditd`, FIM, сеть, Docker, `systemd`, веб/WAF/БД, `fail2ban`), корреляция MITRE ATT&CK, аналитика инцидентов за 1/7/30 дней, корреляция источников между нодами, журнал действий операторов и активное реагирование. Виджет: открытые инциденты.
- **Caddy Manager** (`caddy-manager`) — единый Reverse Proxy и хостинг статических сайтов (ZIP) на Caddy с автовыпуском HTTPS (TLS-ALPN-01 / Cloudflare DNS-01), автоподсказкой сервисов на ноде, Basic Auth, IP allowlist и zero-downtime `caddy reload`. Виджет: маршруты и истекающие TLS-сертификаты.
- **AdGuard Home** (`adguard-home`) — сетевой DNS-блокировщик рекламы и трекеров (DoH / DoT) с автонастройкой и статистикой. Виджет: DNS-ноды и срок действия TLS.
- **Stalwart Mail** (`stalwart-mail`) — почтовый сервер Stalwart (SMTP / IMAP / JMAP) + опциональная веб-почта SnappyMail. Виджет: почтовые ноды и веб-почта.
- **Midnight Protocol** (`midnight-protocol`) — комплект из 9 инструментов анализа угроз в изолированном read-only контейнере (loopback + SSH-туннель по умолчанию, опциональный HTTPS через Caddy). Образ собирается CI в `ghcr.io/ghostoftheeleven/midnight-protocol`. Виджет: активные инстансы и срок TLS.
- **RustDesk Server** (`rustdesk`) — собственный сервер удалённого рабочего стола (`hbbs` + `hbbr`) с QR-кодом быстрой настройки. Виджет: развёрнутые серверы.

### Docker-сервисы (`docker-service`)

- **PrivateBin** (`privatebin`) — шифрованный обмен текстом и паролями.
- **LibreSpeed** (`librespeed`) — тест скорости канала до ноды.

---

## Проверка и публикация

- `node scripts/check-catalog.mjs` — строгая валидация `catalog.json` (`schema_version: 1`, разрешения SDK v5, commit-pinned URL, SHA-256 бандлов и digest-пины образов).
- `node scripts/check-midnight-version.mjs` — проверка согласованности версий и неизменяемости тегов `midnight-protocol`.
- `node --test scripts/*.test.mjs` — полный набор unit/интеграционных тестов каталога, SDK v5 виджетов и всех плагинов (Node.js 22.13+, Bash).
- `node scripts/publish-plugin.mjs <plugin-id> [--version X.Y.Z] --change "..."` — публикация новой версии плагина в `catalog.json` с пересчётом SHA-256 и закреплением на текущий `HEAD`-коммит. Версия должна строго увеличиваться, история идёт от новых версий к старым. CI сравнивает изменённые записи каталога с `CATALOG_BASE_SHA`.
- `node scripts/refresh-image-digests.mjs --check` — сверка с реестрами без записи файлов, коммитов и отката Git. Без `--check` скрипт изменяет файлы и создаёт коммиты.
- `../Dementia-panel/server/node_modules/.bin/tsx scripts/check-panel-contract.mjs ../Dementia-panel` — проверка каталога и порядка версий валидатором панели. Нужны установленные зависимости `server`. В CI используется `main` панели.

---

## Сторонние репозитории и создание своих плагинов

Dementia Panel поддерживает сторонние репозитории плагинов: автор публикует собственный `catalog.json` с числовой `schema_version: 1` и декларативными сервисами `kind: "docker-service"`, а администратор подключает его в панели через **Каталог плагинов → Репозитории → Добавить**.

Полная спецификация формата, правила валидации, шаблоны `{{host}}` / `{{port}}` / `{{secret:N}}` и пошаговая инструкция публикации находятся в документе [«Система плагинов Dementia Panel»](https://github.com/ghostoftheeleven/dementia-panel/blob/main/docs/plugins.md).

Краткий чек-лист перед публикацией:

- используйте прямой `https://` URL к `catalog.json` без редиректов (`http://` допустим только для локального loopback-теста);
- объявляйте только `kind: "docker-service"` — `builtin`, `runtime` и поле `runtime` доступны только официальному каталогу;
- в `docker.volumes` указывайте только именованные тома Docker (`имя_тома:/путь`), а не bind-mount с хоста (`/opt/data:/data`);
- если используете `script_url`, всегда добавляйте актуальный `script_sha256` (64 hex-символа) и пересчитывайте его при каждом изменении скрипта.
