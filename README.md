# Dementia Panel — Официальный каталог плагинов

Публичный репозиторий официальных плагинов для [Dementia Panel](https://github.com/ghostoftheeleven/dementia-panel).

Панель подключена к этому репозиторию по постоянной ссылке:

```
https://raw.githubusercontent.com/ghostoftheeleven/dementia-plugins/main/catalog.json
```

Обновления `catalog.json` и скриптов Docker-плагинов подтягиваются в панели через **Каталог плагинов → Репозитории → Обновить** (и автоматически по расписанию) **без обновления самой панели**.

## Состав каталога

- **AmneziaWG** (`amneziawg`) — VPN-ноды AmneziaWG 1.x / 3.x, подписки (Incy, Hiddify / sing-box, mihomo), мосты и партнёры.
- **VLESS Reality** (`vless-reality`) — VPN-ноды Xray VLESS + Reality (TCP / XHTTP) и вход через Cloudflare CDN.
- **RustDesk Server** (`rustdesk`) — собственный сервер удалённого рабочего стола (`hbbs` + `hbbr`).
- **AdGuard Home** (`adguard-home`) — сетевой DNS-блокировщик рекламы и трекеров с автонастройкой, статистикой и управлением защитой.
- **Stalwart Mail** (`stalwart-mail`) — корпоративный почтовый сервер Stalwart (SMTP/IMAP/JMAP, zstd-сжатие и дедупликация вложений, S3) + опциональная веб-почта SnappyMail.
- **PrivateBin** (`privatebin`) — шифрованный обмен текстом и паролями.
- **LibreSpeed** (`librespeed`) — тест скорости канала до ноды.
- **Caddy Manager** (`caddy-manager`) — единый Reverse Proxy (Caddy) с автовыпуском HTTPS (TLS-ALPN-01 / Cloudflare DNS-01), автоподсказкой установленных сервисов на ноде, Basic Auth, IP allowlist и zero-downtime `caddy reload`.
- **Сирена** (`sirena`) — мини-SIEM и углублённый мониторинг Linux-нод (SSH-переборы, `auditd`/процессы, внешние подключения и порты, FIM критичных файлов, Docker, `systemd`, `fail2ban`), корреляция с MITRE ATT&CK, уведомления в Telegram и активное реагирование (блокировка IP через `nftables`/`iptables`, завершение SSH-сессий и процессов).
- **Midnight Protocol** (`midnight-protocol`) — комплект из 9 инструментов анализа угроз в изолированном read-only контейнере (вся обработка в оперативной памяти) с управлением из панели и переходом на HTTPS по домену (Let's Encrypt через Caddy): IoC-анализатор артефактов (форк идеи [Zero-Breach-Toolkit](https://github.com/interplains/Zero-Breach-Toolkit)), разбор писем EML/MSG с детекцией QR-quishing и подмены типов вложений, аудит Email Security (SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI) и Security Headers с оценкой A+..F, OSINT Hub с pivot-ссылками, справочник 6119 портов, а также полностью браузерные DataForge (аналог CyberChef), LOLBAS Checker и генератор Reverse Shell. Образ собирается CI из `plugins/midnight-protocol` в `ghcr.io/ghostoftheeleven/midnight-protocol`.

## Проверка каталога

Валидатор `scripts/check-catalog.mjs` проверяет, что в корне `catalog.json` указана числовая `schema_version: 1` (не строка `"1"` и не другая версия), а также валидирует метаданные плагинов, закреплённые commit SHA и контрольные суммы runtime-файлов. Локально проверка запускается командой `node scripts/check-catalog.mjs`; регрессионные тесты валидатора и Сирены — `node --test scripts/*.test.mjs` (Node.js 22.13+, Bash и Python 3). Эти проверки выполняются в CI job `catalog-check`.

После обновления Сирены до 1.1.4 нажмите «Переустановить» на каждой ноде **без предварительного удаления**: так обновится код восстановления ID после сбоя, а журнал и позиция чтения сохранятся. Сохранение настроек передаёт конфигурацию установленным агентам и перезапускает их только при изменении конфигурации. Если нода была недоступна, повторите сохранение после восстановления связи.

## Сторонние репозитории и создание своих плагинов

Dementia Panel поддерживает сторонние репозитории плагинов: автор публикует собственный `catalog.json` с числовой `schema_version: 1` и декларативными сервисами `kind: "docker-service"`, а администратор подключает его в панели через **Каталог плагинов → Репозитории → Добавить**. Такой плагин описывает Docker-образ, порты, переменные окружения, именованные тома, команду запуска и ссылки для интерфейса; панель сама устанавливает контейнер на выбранную ноду по SSH.

Полная спецификация формата, правила валидации, шаблоны `{{host}}` / `{{port}}` / `{{secret:N}}`, внешние скрипты и пошаговая инструкция публикации находятся в документе [«Система плагинов Dementia Panel»](https://github.com/ghostoftheeleven/dementia-panel/blob/main/docs/plugins.md).

Краткий чек-лист перед публикацией:

- используйте прямой `https://` URL к `catalog.json` без редиректов (`http://` допустим только для локального loopback-теста);
- объявляйте только `kind: "docker-service"` — `builtin`, `runtime` и поле `runtime` доступны только официальному каталогу;
- в `docker.volumes` указывайте только именованные тома Docker (`имя_тома:/путь`), а не bind-mount с хоста (`/opt/data:/data`);
- если используете `script_url`, всегда добавляйте актуальный `script_sha256` (64 hex-символа) и пересчитывайте его при каждом изменении скрипта.
