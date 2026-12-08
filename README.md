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
- **Midnight Protocol** (`midnight-protocol`) — комплект из 9 инструментов анализа угроз в изолированном read-only контейнере (вся обработка в оперативной памяти) с управлением из панели и переходом на HTTPS по домену (Let's Encrypt через Caddy): IoC-анализатор артефактов (форк идеи [Zero-Breach-Toolkit](https://github.com/interplains/Zero-Breach-Toolkit)), разбор писем EML/MSG с детекцией QR-quishing и подмены типов вложений, аудит Email Security (SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI) и Security Headers с оценкой A+..F, OSINT Hub с pivot-ссылками, справочник 6119 портов, а также полностью браузерные DataForge (аналог CyberChef), LOLBAS Checker и генератор Reverse Shell. Образ собирается CI из `plugins/midnight-protocol` в `ghcr.io/ghostoftheeleven/midnight-protocol`.
