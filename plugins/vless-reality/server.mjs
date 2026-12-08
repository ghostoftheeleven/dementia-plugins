import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

/**
 * VLESS Reality — самодостаточный серверный ESM-модуль плагина для Dementia Panel Runtime v3.
 * Монтируется на /api/p/vless-reality, поставляет deploy-скрипт Xray, проверку сайтов маскировки
 * Reality и генераторы серверных/клиентских конфигураций через ctx.registerProtocolProvider.
 */

// Полный текст server/src/scripts/deploy-xray.sh эталонной панели; строки объединяются строго LF.
const DEPLOY_SCRIPT = [
  "#!/bin/bash",
  "set -euo pipefail",
  "",
  "# ==============================================================================",
  "# Dementia Panel - Xray (VLESS + Reality) Remote Deployment Script",
  "#",
  "# Скрипт передаётся панелью через stdin (не сохраняется на диск) с переменными:",
  "#   VLESS_PORT      - TCP-порт Xray (VLESS)",
  "#   XRAY_CONF_B64   - полный config.json в base64",
  "#   XRAY_IMAGE      - Docker-образ Xray-core",
  "#   XRAY_CONTAINER  - имя контейнера (по умолчанию dementia-xray)",
  "#   XRAY_CONF_DIR   - каталог конфигурации (по умолчанию /opt/dementia-xray)",
  "#   XRAY_CDN_PORT   - TCP-порт входа через CDN (VLESS + XHTTP + TLS), пусто — входа нет",
  "#   PANEL_IP        - IP панели (исключается из блокировок fail2ban)",
  "# ==============================================================================",
  "",
  "export DEBIAN_FRONTEND=noninteractive",
  "umask 077",
  "",
  ": \"${VLESS_PORT:?VLESS_PORT не задан}\"",
  ": \"${XRAY_CONF_B64:?XRAY_CONF_B64 не задан}\"",
  "",
  "CONTAINER_NAME=\"${XRAY_CONTAINER:-dementia-xray}\"",
  "IMAGE_NAME=\"${XRAY_IMAGE:-ghcr.io/xtls/xray-core:26.11.9}\"",
  "PANEL_IP=\"${PANEL_IP:-}\"",
  "XRAY_DIR=\"${XRAY_CONF_DIR:-/opt/dementia-xray}\"",
  "CDN_PORT=\"${XRAY_CDN_PORT:-}\"",
  "case \"$CDN_PORT\" in",
  "  \"\") ;;",
  "  *[!0-9]*) echo \"Ошибка: XRAY_CDN_PORT должен быть числом\"; exit 1 ;;",
  "esac",
  "",
  "case \"$CONTAINER_NAME\" in",
  "  amnezia*)",
  "    echo \"Ошибка: запрещено использовать имя $CONTAINER_NAME (контейнеры amnezia-* принадлежат AmneziaWG)!\"",
  "    exit 1",
  "    ;;",
  "esac",
  "",
  "echo \"[1/6] Проверка системных требований и окружения...\"",
  "if [ \"$EUID\" -ne 0 ]; then",
  "  echo \"Ошибка: скрипт должен выполняться с правами root (sudo)!\"",
  "  exit 1",
  "fi",
  "",
  "# Контейнер с нашим именем, но без метки панели — чужой: ничего не меняем (проверка до любых изменений на хосте)",
  "if command -v docker >/dev/null 2>&1 && docker ps -a --format '{{.Names}}' | grep -Fxq \"$CONTAINER_NAME\" && [ ! -f \"$XRAY_DIR/dementia.env\" ]; then",
  "  echo \"Ошибка: контейнер $CONTAINER_NAME уже существует, но метки панели $XRAY_DIR/dementia.env нет — удалите его вручную.\"",
  "  exit 1",
  "fi",
  "",
  "# Detect package manager",
  "if command -v apt-get >/dev/null 2>&1; then",
  "  PM=\"apt\"",
  "elif command -v dnf >/dev/null 2>&1; then",
  "  PM=\"dnf\"",
  "elif command -v yum >/dev/null 2>&1; then",
  "  PM=\"yum\"",
  "else",
  "  echo \"Предупреждение: неизвестный менеджер пакетов. Попытка продолжить...\"",
  "  PM=\"unknown\"",
  "fi",
  "",
  "ARCH=$(uname -m)",
  "if [ \"$ARCH\" != \"x86_64\" ] && [ \"$ARCH\" != \"amd64\" ]; then",
  "  echo \"Ошибка: архитектура $ARCH не поддерживается — образ $IMAGE_NAME собран для amd64.\"",
  "  exit 1",
  "fi",
  "",
  "echo \"[2/6] Проверка и установка Docker...\"",
  "if ! command -v docker >/dev/null 2>&1; then",
  "  echo \"Docker не найден. Запуск автоматической установки Docker...\"",
  "  if [ \"$PM\" = \"apt\" ]; then",
  "    apt-get update -y </dev/null",
  "    apt-get install -y ca-certificates curl gnupg </dev/null",
  "    install -m 0755 -d /etc/apt/keyrings",
  "    OS_ID=$(. /etc/os-release && echo \"$ID\")",
  "    OS_CODENAME=$(. /etc/os-release && echo \"${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}\")",
  "    case \"$OS_ID\" in",
  "      ubuntu|debian) ;;",
  "      *) if grep -qi ubuntu /etc/os-release; then OS_ID=ubuntu; else OS_ID=debian; fi ;;",
  "    esac",
  "    curl -fsSL \"https://download.docker.com/linux/${OS_ID}/gpg\" | gpg --dearmor -o /etc/apt/keyrings/docker.gpg --yes",
  "    chmod a+r /etc/apt/keyrings/docker.gpg",
  "    echo \"deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${OS_ID} ${OS_CODENAME} stable\" > /etc/apt/sources.list.d/docker.list",
  "    chmod 644 /etc/apt/sources.list.d/docker.list",
  "    apt-get update -y </dev/null",
  "    apt-get install -y docker-ce docker-ce-cli containerd.io </dev/null",
  "  elif [ \"$PM\" = \"dnf\" ] || [ \"$PM\" = \"yum\" ]; then",
  "    $PM install -y dnf-plugins-core </dev/null >/dev/null 2>&1 || $PM install -y yum-utils </dev/null >/dev/null 2>&1 || true",
  "    if command -v dnf >/dev/null 2>&1; then",
  "      dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo",
  "    else",
  "      yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo",
  "    fi",
  "    $PM install -y docker-ce docker-ce-cli containerd.io </dev/null",
  "  else",
  "    curl -fsSL https://get.docker.com | sh",
  "  fi",
  "  # На хостах без systemd (OpenVZ/LXC-шаблоны, WSL) systemctl нет или она не работает, а dockerd уже может быть запущен",
  "  if command -v systemctl >/dev/null 2>&1; then",
  "    systemctl enable --now docker </dev/null 2>/dev/null || echo \"Предупреждение: systemctl enable --now docker завершился с ошибкой\"",
  "  fi",
  "  if ! docker info >/dev/null 2>&1; then",
  "    echo \"Ошибка: Docker установлен, но не запущен. На OpenVZ/LXC без systemd запустите dockerd вручную или выберите хостинг с KVM.\"",
  "    exit 1",
  "  fi",
  "  echo \"Docker успешно установлен!\"",
  "else",
  "  echo \"Docker уже установлен: $(docker --version)\"",
  "fi",
  "",
  "echo \"[3/6] Загрузка официального образа Xray-core...\"",
  "# Без таймаута зависший реестр держит pull дольше SSH-сессии панели, и процесс остаётся бесхозным на ноде",
  "if command -v timeout >/dev/null 2>&1; then",
  "  timeout -s TERM -k 30 1080 docker pull \"$IMAGE_NAME\"",
  "else",
  "  docker pull \"$IMAGE_NAME\"",
  "fi",
  "",
  "echo \"[4/6] Подготовка конфигурации Xray-core...\"",
  "mkdir -p \"$XRAY_DIR\"",
  "chmod 700 \"$XRAY_DIR\"",
  "echo \"$XRAY_CONF_B64\" | base64 -d > \"$XRAY_DIR/config.new.json\"",
  "chmod 600 \"$XRAY_DIR/config.new.json\"",
  "# Образ distroless запускается не от root: конфиг 600 и порты < 1024 требуют --user 0:0",
  "if ! docker run --rm --user 0:0 -v \"$XRAY_DIR:/etc/xray:ro\" \"$IMAGE_NAME\" run -test -c /etc/xray/config.new.json; then",
  "  rm -f \"$XRAY_DIR/config.new.json\"",
  "  echo \"Ошибка: Xray отклонил сгенерированную конфигурацию, работающий контейнер не тронут.\"",
  "  exit 1",
  "fi",
  "mv -f \"$XRAY_DIR/config.new.json\" \"$XRAY_DIR/config.json\"",
  "printf 'VLESS_PORT=%s\\nXRAY_IMAGE=%s\\n' \"$VLESS_PORT\" \"$IMAGE_NAME\" > \"$XRAY_DIR/dementia.env.new\"",
  "chmod 600 \"$XRAY_DIR/dementia.env.new\"",
  "mv -f \"$XRAY_DIR/dementia.env.new\" \"$XRAY_DIR/dementia.env\"",
  "",
  "# Удаляется только свой контейнер (метка проверена на шаге 1); контейнеры AmneziaWG не трогаем",
  "if docker ps -a --format '{{.Names}}' | grep -Fxq \"$CONTAINER_NAME\"; then",
  "  echo \"Остановка и удаление старого контейнера $CONTAINER_NAME...\"",
  "  docker rm -f \"$CONTAINER_NAME\" >/dev/null 2>&1 || true",
  "fi",
  "",
  "echo \"[5/6] Запуск контейнера $CONTAINER_NAME...\"",
  "docker run -d \\",
  "  --name \"$CONTAINER_NAME\" \\",
  "  --restart always \\",
  "  --network host \\",
  "  --user 0:0 \\",
  "  -v \"$XRAY_DIR:/etc/xray\" \\",
  "  \"$IMAGE_NAME\" \\",
  "  run -c /etc/xray/config.json >/dev/null",
  "",
  "# Открытие TCP-порта в активном фаерволе хоста",
  "for OPEN_PORT in \"$VLESS_PORT\" $CDN_PORT; do",
  "  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q \"Status: active\"; then",
  "    ufw allow \"${OPEN_PORT}/tcp\" >/dev/null 2>&1 || true",
  "  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "    firewall-cmd --permanent --add-port=\"${OPEN_PORT}/tcp\" >/dev/null 2>&1 || true",
  "    firewall-cmd --reload >/dev/null 2>&1 || true",
  "  fi",
  "done",
  "",
  "echo \"[6/6] Настройка защиты SSH от перебора паролей (fail2ban)...\"",
  "if ! command -v fail2ban-client >/dev/null 2>&1; then",
  "  if [ \"$PM\" = \"apt\" ]; then",
  "    apt-get install -y fail2ban </dev/null || true",
  "  elif [ \"$PM\" = \"dnf\" ] || [ \"$PM\" = \"yum\" ]; then",
  "    $PM install -y epel-release </dev/null >/dev/null 2>&1 || true",
  "    $PM install -y fail2ban </dev/null || true",
  "  fi",
  "fi",
  "",
  "if command -v fail2ban-client >/dev/null 2>&1; then",
  "  SSH_PORT=$(sshd -T 2>/dev/null | awk '$1 == \"port\" {print $2; exit}' || true)",
  "  SSH_PORT=${SSH_PORT:-ssh}",
  "  if [ -f /var/log/auth.log ] || [ -f /var/log/secure ]; then BACKEND=auto; else BACKEND=systemd; fi",
  "  IGNORE_IP=\"127.0.0.1/8 ::1\"",
  "  case \"$PANEL_IP\" in",
  "    *[!0-9a-fA-F.:]*|\"\") ;;",
  "    *) IGNORE_IP=\"$IGNORE_IP $PANEL_IP\" ;;",
  "  esac",
  "  mkdir -p /etc/fail2ban/jail.d",
  "  rm -f /etc/fail2ban/jail.d/demension-sshd.local",
  "  cat > /etc/fail2ban/jail.d/dementia-sshd.local <<EOF",
  "[sshd]",
  "enabled = true",
  "port = ${SSH_PORT}",
  "filter = sshd",
  "backend = ${BACKEND}",
  "ignoreip = ${IGNORE_IP}",
  "maxretry = 4",
  "findtime = 600",
  "bantime = 86400",
  "EOF",
  "  chmod 644 /etc/fail2ban/jail.d/dementia-sshd.local",
  "  systemctl enable fail2ban >/dev/null 2>&1 || true",
  "  systemctl restart fail2ban >/dev/null 2>&1 || true",
  "  echo \"✓ Защита SSH (fail2ban) активирована (порт ${SSH_PORT}, maxretry=4, bantime=24h)\"",
  "fi",
  "",
  "port_listening() {",
  "  if command -v ss >/dev/null 2>&1; then",
  "    if ss -tln 2>/dev/null | grep -Eq \"[: ]${VLESS_PORT}\\b\"; then",
  "      return 0",
  "    fi",
  "  fi",
  "  if command -v netstat >/dev/null 2>&1; then",
  "    if netstat -tln 2>/dev/null | grep -Eq \"[: ]${VLESS_PORT}\\b\"; then",
  "      return 0",
  "    fi",
  "  fi",
  "  if (echo > \"/dev/tcp/127.0.0.1/${VLESS_PORT}\") >/dev/null 2>&1; then",
  "    return 0",
  "  fi",
  "  return 1",
  "}",
  "",
  "# Ожидание поднятия порта (до 20 с)",
  "for _ in 1 2 3 4 5 6 7 8 9 10; do",
  "  if [ \"$(docker inspect -f '{{.State.Running}}' \"$CONTAINER_NAME\" 2>/dev/null)\" = \"true\" ] && port_listening; then",
  "    echo \"=================================================================\"",
  "    echo \"🎉 УСПЕХ: Xray (VLESS) успешно запущен и слушает порт $VLESS_PORT!\"",
  "    echo \"=================================================================\"",
  "    echo \"---DEMENTIA_OK---\"",
  "    exit 0",
  "  fi",
  "  sleep 2",
  "done",
  "",
  "echo \"Ошибка: порт $VLESS_PORT не слушается спустя 20 с. Логи контейнера:\"",
  "docker logs --tail 30 \"$CONTAINER_NAME\" 2>&1 || true",
  "exit 1",
].join('\n') + '\n';

const XRAY_API_PORT = 10085;
const XRAY_INBOUND_TAG = 'vless-in';
const XRAY_CDN_INBOUND_TAG = 'vless-cdn';
const XRAY_IMAGE = 'ghcr.io/xtls/xray-core:26.11.9';
const XRAY_CONTAINER = 'dementia-xray';
const XRAY_CONF_DIR = '/opt/dementia-xray';
const XRAY_CONF_PATH = `${XRAY_CONF_DIR}/config.json`;
const DEFAULT_VLESS_PORT = 443;
const CDN_ALPN = ['h2', 'http/1.1'];
const PRIVATE_NETWORKS = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
  '::1/128', 'fc00::/7', 'fe80::/10',
];

const VLESS_FLOWS = ['xtls-rprx-vision', ''];
const VLESS_TRANSPORTS = ['tcp', 'xhttp'];
const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one'];
const VLESS_FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random', 'randomized'];

// TLS 1.3 + HTTP/2, не за Cloudflare. www.microsoft.com и www.apple.com намеренно не используются:
// Xray 26 предупреждает, что с ними сервер блокируют чаще.
const DEFAULT_REALITY_TARGETS = [
  'dl.google.com',
  'www.samsung.com',
  'www.nvidia.com',
];

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/i;
const SHORT_ID_RE = /^([0-9a-f]{2}){0,8}$/;
const XHTTP_PATH_RE = /^\/[A-Za-z0-9._~\/-]{0,63}$/;

const VLESS_CLIENTS = [
  {
    name: 'Hiddify',
    url: 'https://hiddify.com',
    platforms: ['android', 'ios', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка подписки (формат Hiddify / sing-box определяется автоматически) или ?format=singbox',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Универсальный клиент на sing-box: VLESS Reality TCP/XHTTP, вход через CDN, автообновляемые подписки.',
  },
  {
    name: 'Incy',
    url: 'https://incy.cc',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux', 'androidtv', 'appletv'],
    mode: 'subscription',
    link: 'Основная ссылка подписки',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Понимает смешанные подписки AmneziaWG + VLESS Reality и оформление подписки панели.',
  },
  {
    name: 'FlClash / FlClashX',
    url: 'https://github.com/chen08209/FlClash',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (mihomo определяется автоматически) или ?format=clash',
    reality: 'да',
    xhttp: 'да, в свежем ядре mihomo',
    cdn: 'да',
    note: 'Клиент семейства Clash/mihomo для десктопа и Android.',
  },
  {
    name: 'v2rayNG',
    url: 'https://github.com/2dust/v2rayNG',
    platforms: ['android'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'да, в свежих версиях',
    cdn: 'да',
    note: 'Android-клиент на Xray-core; подписки лучше открывать через Hiddify/Incy, а одиночные ключи можно импортировать напрямую.',
  },
  {
    name: 'v2rayN',
    url: 'https://github.com/2dust/v2rayN',
    platforms: ['windows', 'linux', 'macos'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'да, в свежих версиях',
    cdn: 'да',
    note: 'Десктопный клиент на Xray-core.',
  },
  {
    name: 'Happ',
    url: 'https://happ.su',
    platforms: ['ios', 'android', 'windows', 'macos'],
    mode: 'subscription',
    link: 'Основная ссылка подписки или отдельная ссылка vless://',
    reality: 'да',
    xhttp: 'да',
    cdn: 'да',
    note: 'Мультиплатформенный клиент с поддержкой современных транспортов Xray.',
  },
  {
    name: 'Streisand',
    url: 'https://apps.apple.com/app/streisand/id6450534064',
    platforms: ['ios'],
    mode: 'single-link',
    link: 'Отдельная ссылка vless:// или QR-код',
    reality: 'да',
    xhttp: 'ограниченно, зависит от версии',
    cdn: 'да',
    note: 'Простой iOS-клиент; для полной поддержки XHTTP и подписок предпочтительнее Hiddify или Incy.',
  },
];

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function formatEndpointHost(host) {
  const value = String(host ?? '').trim();
  return value.includes(':') && !value.startsWith('[') ? `[${value}]` : value;
}

/** Строгая валидация доменного имени: не URL, не IP, без порта, схемы, путей и спецсимволов. */
function isValidDnsDomain(value) {
  if (typeof value !== 'string') return false;
  const s = value.trim().toLowerCase();
  if (!s || s.length > 253) return false;
  if (net.isIP(s)) return false;
  if (s.includes('/') || s.includes(':') || s.includes('?') || s.includes('#') || s.includes('@')) return false;
  return HOSTNAME_RE.test(s);
}

function normalizeDnsDomain(value) {
  const domain = String(value ?? '').trim().toLowerCase();
  return isValidDnsDomain(domain) ? domain : null;
}

/** Публичный IP: исключает loopback, RFC1918, link-local, CGNAT, multicast и локальные IPv6. */
function isPublicIp(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const trimmed = ip.trim().replace(/%.*$/, '');
  if (net.isIPv4(trimmed)) {
    const parts = trimmed.split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return false;
    const [a, b] = parts;
    if (a === 0) return false;
    if (a === 127) return false;
    if (a === 10) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a >= 224) return false;
    return true;
  }
  if (net.isIPv6(trimmed)) {
    const lower = trimmed.toLowerCase();
    if (lower === '::1' || lower === '::') return false;
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(lower);
    if (mapped) return isPublicIp(mapped[1]);
    const firstHextet = Number.parseInt(lower.split(':')[0] || '0', 16);
    if ((firstHextet & 0xffc0) === 0xfe80) return false;
    if ((firstHextet & 0xfe00) === 0xfc00) return false;
    return true;
  }
  return false;
}

/** Разбор недоверенного вывода SSH-проверки кандидатов: только ожидаемые домены, строго один раз. */
function parseCandidatesStdout(stdout, expectedDomains) {
  const byDomain = new Map();
  const expectedSet = new Set(expectedDomains.map((d) => d.toLowerCase()));
  const lines = String(stdout ?? '').split('\n').map((line) => line.trim()).filter(Boolean);

  for (const line of lines) {
    const parts = line.split('\t');
    if (parts.length < 5) continue;
    const [domain, httpVersion, timeSecStr, exitCodeStr, remoteIp] = parts;
    const dLower = domain.toLowerCase();
    if (!expectedSet.has(dLower) || byDomain.has(dLower)) continue;

    const exitCode = Number.parseInt(exitCodeStr, 10);
    const timeSec = Number.parseFloat(timeSecStr);
    const isExitOk = Number.isInteger(exitCode) && exitCode === 0;
    const isHttp2 = httpVersion === '2' || httpVersion === '2.0';
    const isPublic = isPublicIp(remoteIp);
    const isValidTime = Number.isFinite(timeSec) && timeSec >= 0 && timeSec <= 60;
    const suitable = isExitOk && isHttp2 && isPublic && isValidTime;
    byDomain.set(dLower, {
      domain: dLower,
      latency_ms: suitable ? Math.max(1, Math.round(timeSec * 1000)) : null,
      suitable,
    });
  }

  return expectedDomains.map((domain) => {
    const found = byDomain.get(domain.toLowerCase());
    return found ?? { domain: domain.toLowerCase(), latency_ms: null, suitable: false };
  });
}

/** Один shell-скрипт проверки кандидатов с ноды: TLS 1.3 + HTTP/2 + публичный IP назначения. */
function buildCandidatesScript(domains) {
  return [
    'if ! command -v curl >/dev/null 2>&1; then echo ERR_NO_CURL; exit 0; fi',
    'if ! curl -V 2>/dev/null | grep -i -q HTTP2; then echo ERR_NO_HTTP2; exit 0; fi',
    `for d in ${domains.map((d) => shellQuote(d)).join(' ')}; do`,
    '  res=$(curl -sS --tlsv1.3 --tls-max 1.3 --http2 --proto =https --connect-timeout 3 --max-time 6 --output /dev/null --write-out "%{http_version}\t%{time_total}\t0\t%{remote_ip}" "https://$d:443" 2>/dev/null)',
    '  ec=$?',
    '  if [ $ec -eq 0 ]; then',
    '    printf "%s\t%s\n" "$d" "$res"',
    '  else',
    '    printf "%s\t0\t0\t%s\t-\n" "$d" "$ec"',
    '  fi',
    'done',
  ].join('\n');
}

function normalizeDomains(input, extraDomain) {
  let raw = DEFAULT_REALITY_TARGETS.slice();
  if (Array.isArray(input) && input.length > 0) raw = input.map((item) => String(item ?? '').trim().toLowerCase());
  const domains = [];
  for (const item of raw) {
    const domain = normalizeDnsDomain(item);
    if (!domain) throw new Error(`Некорректный домен кандидата Reality: ${String(item)}`);
    if (!domains.includes(domain)) domains.push(domain);
  }
  const hasExtra = extraDomain !== undefined && extraDomain !== null && String(extraDomain).trim() !== '';
  const extra = normalizeDnsDomain(extraDomain);
  if (hasExtra && !extra) throw new Error('Укажите корректное доменное имя (без http://, IP и порта)');
  if (extra && !domains.includes(extra)) domains.push(extra);
  return domains.slice(0, 32);
}

function validPort(value, fallback = 443) {
  if (value === undefined || value === null || value === '') return fallback;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Порт должен быть числом от 1 до 65535');
  return port;
}

/** Прямая проверка TLS 1.3/HTTP2 кандидата с панели средствами node:tls. */
function testRealityTargetDirect(domainInput, portInput = 443, timeoutMs = 6000) {
  const domain = normalizeDnsDomain(domainInput);
  if (!domain) return Promise.reject(new Error('Укажите корректное доменное имя (без http://, IP и порта)'));
  const port = validPort(portInput);

  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    let socket;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      try { socket?.destroy(); } catch {}
      resolve({
        domain,
        port,
        suitable: false,
        latency_ms: null,
        tls_version: null,
        alpn: null,
        remote_ip: null,
        public_ip: false,
        authorized: false,
        error: null,
        ...result,
      });
    };

    socket = tls.connect({
      host: domain,
      port,
      servername: domain,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ALPNProtocols: ['h2'],
      rejectUnauthorized: true,
    });
    socket.setTimeout(timeoutMs);
    socket.once('secureConnect', () => {
      const latency = Math.max(1, Date.now() - started);
      const remoteIp = socket.remoteAddress ? String(socket.remoteAddress).replace(/%.*$/, '') : null;
      const protocol = socket.getProtocol() || null;
      const alpn = socket.alpnProtocol || null;
      const publicIp = isPublicIp(remoteIp);
      const suitable = protocol === 'TLSv1.3' && alpn === 'h2' && publicIp && socket.authorized === true;
      finish({
        suitable,
        latency_ms: suitable ? latency : null,
        tls_version: protocol,
        alpn,
        remote_ip: remoteIp,
        public_ip: publicIp,
        authorized: socket.authorized === true,
        error: suitable ? null : 'Домен не прошёл проверку TLS 1.3 + HTTP/2 на публичном адресе',
      });
    });
    socket.once('timeout', () => finish({ error: 'Тайм-аут TLS-подключения' }));
    socket.once('error', (err) => finish({ error: err instanceof Error ? err.message : String(err) }));
  });
}

function chooseBestCandidate(candidates) {
  return candidates
    .filter((item) => item && item.suitable)
    .sort((a, b) => (a.latency_ms ?? Number.MAX_SAFE_INTEGER) - (b.latency_ms ?? Number.MAX_SAFE_INTEGER))[0] ?? null;
}

function parseShortIds(value) {
  if (Array.isArray(value)) return value.map(String);
  if (typeof value === 'string' && value) {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }
  return [];
}

function generateXhttpPath() {
  return `/${crypto.randomBytes(8).toString('hex')}`;
}

function generateShortId(bytes = 8) {
  return crypto.randomBytes(bytes).toString('hex');
}

function generateVlessParams() {
  const sni = DEFAULT_REALITY_TARGETS[crypto.randomInt(DEFAULT_REALITY_TARGETS.length)];
  return {
    reality_sni: sni,
    reality_dest: `${sni}:443`,
    reality_short_ids: [generateShortId()],
    xray_flow: 'xtls-rprx-vision',
    xray_fingerprint: 'chrome',
    xray_transport: 'tcp',
    xhttp_path: generateXhttpPath(),
    xhttp_mode: 'auto',
  };
}

function vlessParamsFromRow(row) {
  const sni = typeof row?.reality_sni === 'string' && row.reality_sni ? row.reality_sni : DEFAULT_REALITY_TARGETS[0];
  return {
    reality_sni: sni,
    reality_dest: typeof row?.reality_dest === 'string' && row.reality_dest ? row.reality_dest : `${sni}:443`,
    reality_short_ids: parseShortIds(row?.reality_short_ids),
    xray_flow: row?.xray_flow === '' ? '' : 'xtls-rprx-vision',
    xray_fingerprint: typeof row?.xray_fingerprint === 'string' && row.xray_fingerprint ? row.xray_fingerprint : 'chrome',
    xray_transport: row?.xray_transport === 'xhttp' ? 'xhttp' : 'tcp',
    xhttp_path: typeof row?.xhttp_path === 'string' && XHTTP_PATH_RE.test(row.xhttp_path) ? row.xhttp_path : '/',
    xhttp_mode: XHTTP_MODES.includes(row?.xhttp_mode) ? row.xhttp_mode : 'auto',
  };
}

function vlessParamsToColumns(params) {
  return {
    reality_sni: params.reality_sni,
    reality_dest: params.reality_dest,
    reality_short_ids: JSON.stringify(params.reality_short_ids),
    xray_flow: params.xray_flow,
    xray_fingerprint: params.xray_fingerprint,
    xray_transport: params.xray_transport,
    xhttp_path: params.xhttp_path,
    xhttp_mode: params.xhttp_mode,
  };
}

function validateVlessParams(params) {
  if (typeof params.reality_sni !== 'string' || !HOSTNAME_RE.test(params.reality_sni)) {
    return 'SNI Reality должен быть доменным именем (например, dl.google.com)';
  }
  const dest = typeof params.reality_dest === 'string' ? params.reality_dest.match(/^([^:\s]+):(\d{1,5})$/) : null;
  if (!dest || !HOSTNAME_RE.test(dest[1]) || Number(dest[2]) < 1 || Number(dest[2]) > 65535) {
    return 'Адрес маскировки Reality укажите как домен:порт (например, dl.google.com:443)';
  }
  if (!Array.isArray(params.reality_short_ids) || params.reality_short_ids.length < 1 || params.reality_short_ids.length > 8) {
    return 'Нужен от 1 до 8 shortId';
  }
  if (params.reality_short_ids.some((id) => typeof id !== 'string' || !SHORT_ID_RE.test(id))) {
    return 'shortId — hex-строка чётной длины до 16 символов';
  }
  if (!VLESS_FLOWS.includes(params.xray_flow)) return 'Неизвестный flow';
  if (!VLESS_FINGERPRINTS.includes(params.xray_fingerprint)) return 'Неизвестный отпечаток TLS (fingerprint)';
  if (!VLESS_TRANSPORTS.includes(params.xray_transport)) return 'Транспорт — tcp или xhttp';
  if (typeof params.xhttp_path !== 'string' || !XHTTP_PATH_RE.test(params.xhttp_path)) {
    return 'Путь XHTTP начинается с / и содержит до 64 символов: латиница, цифры, . _ ~ - /';
  }
  if (!XHTTP_MODES.includes(params.xhttp_mode)) return 'Режим XHTTP: auto, packet-up, stream-up или stream-one';
  return null;
}

function effectiveFlow(params) {
  return params.xray_transport === 'xhttp' ? '' : params.xray_flow;
}

/** Ключ x25519 из base64 (формат БД) в base64url без = (формат Xray). */
function toXrayKey(base64) {
  return Buffer.from(String(base64 ?? ''), 'base64').toString('base64url');
}

function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  return {
    privateKey: privDer.subarray(16).toString('base64'),
    publicKey: pubDer.subarray(12).toString('base64'),
  };
}

function generateUuid() {
  return crypto.randomUUID();
}

function cdnReady(server) {
  return Boolean(server?.cdn_enabled && server.cdn_domain && server.cdn_port && server.cdn_cert && server.cdn_key);
}

function pemLines(pem) {
  return String(pem ?? '').replace(/\r/g, '').split('\n').filter((line) => line.length > 0);
}

function generateServerConfig(server, clients, decryptSecret) {
  const params = vlessParamsFromRow(server);
  const active = (clients || [])
    .filter((client) => client.client_uuid && client.enabled && !client.owner_blocked && client.subscriber_active !== 0);
  const flow = effectiveFlow(params);
  const users = active.map((client) => ({ id: client.client_uuid, flow, email: `c${client.id}`, level: 0 }));
  const sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'] };
  const realityStream = params.xray_transport === 'xhttp'
    ? { network: 'xhttp', xhttpSettings: { path: params.xhttp_path, mode: 'auto' } }
    : { network: 'tcp' };
  const cdnInbounds = cdnReady(server)
    ? [{
      tag: XRAY_CDN_INBOUND_TAG,
      listen: '0.0.0.0',
      port: Number(server.cdn_port),
      protocol: 'vless',
      settings: { clients: active.map((client) => ({ id: client.client_uuid, flow: '', email: `c${client.id}`, level: 0 })), decryption: 'none' },
      streamSettings: {
        network: 'xhttp',
        xhttpSettings: { path: params.xhttp_path, mode: 'auto' },
        security: 'tls',
        tlsSettings: {
          alpn: CDN_ALPN,
          certificates: [{
            certificate: pemLines(server.cdn_cert),
            key: pemLines(typeof decryptSecret === 'function' ? (decryptSecret(server.cdn_key) ?? '') : server.cdn_key),
          }],
        },
      },
      sniffing,
    }]
    : [];

  return JSON.stringify({
    log: { loglevel: 'warning' },
    api: { tag: 'api', services: ['HandlerService', 'StatsService'] },
    stats: {},
    policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true } } },
    inbounds: [
      {
        tag: 'api',
        listen: '127.0.0.1',
        port: XRAY_API_PORT,
        protocol: 'dokodemo-door',
        settings: { address: '127.0.0.1' },
      },
      {
        tag: XRAY_INBOUND_TAG,
        listen: '0.0.0.0',
        port: server.awg_port,
        protocol: 'vless',
        settings: { clients: users, decryption: 'none' },
        streamSettings: {
          ...realityStream,
          security: 'reality',
          realitySettings: {
            show: false,
            dest: params.reality_dest,
            xver: 0,
            serverNames: [params.reality_sni],
            privateKey: toXrayKey(server.server_private_key),
            shortIds: params.reality_short_ids,
          },
        },
        sniffing,
      },
      ...cdnInbounds,
    ],
    outbounds: [{ protocol: 'freedom', tag: 'direct' }, { protocol: 'blackhole', tag: 'block' }],
    routing: {
      domainStrategy: 'IPIfNonMatch',
      rules: [
        { type: 'field', inboundTag: ['api'], outboundTag: 'api' },
        { type: 'field', ip: PRIVATE_NETWORKS, outboundTag: 'block' },
      ],
    },
  }, null, 2);
}

function cdnEndpoint(server) {
  return { host: server.cdn_address || server.cdn_domain, port: Number(server.cdn_port), domain: server.cdn_domain };
}

function buildVlessCdnLink(server, client, name) {
  const params = vlessParamsFromRow(server);
  const cdn = cdnEndpoint(server);
  const query = [
    ['type', 'xhttp'],
    ['path', params.xhttp_path],
    ['host', cdn.domain],
    ['mode', params.xhttp_mode],
    ['security', 'tls'],
    ['sni', cdn.domain],
    ['alpn', CDN_ALPN.join(',')],
    ['fp', params.xray_fingerprint],
    ['encryption', 'none'],
  ].map(([key, value]) => `${key}=${encodeURIComponent(value)}`).join('&');
  return `vless://${client.client_uuid}@${formatEndpointHost(cdn.host)}:${cdn.port}?${query}#${encodeURIComponent(name)}`;
}

function buildVlessLink(server, client, name, endpointHost, endpointPort) {
  if (server.via_cdn) return buildVlessCdnLink(server, client, name);
  const params = vlessParamsFromRow(server);
  const query = [
    ['type', params.xray_transport],
    ...(params.xray_transport === 'xhttp'
      ? [['path', params.xhttp_path], ['host', params.reality_sni], ['mode', params.xhttp_mode]]
      : []),
    ['security', 'reality'],
    ['pbk', toXrayKey(server.server_public_key)],
    ['fp', params.xray_fingerprint],
    ['sni', params.reality_sni],
    ['sid', params.reality_short_ids[0] ?? ''],
    ...(effectiveFlow(params) ? [['flow', effectiveFlow(params)]] : []),
    ['encryption', 'none'],
  ].map(([key, value]) => `${key}=${encodeURIComponent(value)}`).join('&');
  const host = formatEndpointHost(endpointHost || server.host);
  const port = endpointPort ?? server.awg_port;
  return `vless://${client.client_uuid}@${host}:${port}?${query}#${encodeURIComponent(name)}`;
}

function buildMihomoCdnProxy(server, client, name) {
  const params = vlessParamsFromRow(server);
  const cdn = cdnEndpoint(server);
  return {
    name,
    type: 'vless',
    server: cdn.host,
    port: cdn.port,
    uuid: client.client_uuid,
    network: 'xhttp',
    'xhttp-opts': { path: params.xhttp_path, host: cdn.domain, mode: params.xhttp_mode },
    tls: true,
    udp: true,
    servername: cdn.domain,
    alpn: CDN_ALPN,
    'client-fingerprint': params.xray_fingerprint,
  };
}

function buildMihomoProxy(server, client, name, endpointHost, endpointPort) {
  if (server.via_cdn) return buildMihomoCdnProxy(server, client, name);
  const params = vlessParamsFromRow(server);
  return {
    name,
    type: 'vless',
    server: endpointHost || server.host,
    port: endpointPort ?? server.awg_port,
    uuid: client.client_uuid,
    network: params.xray_transport,
    ...(params.xray_transport === 'xhttp'
      ? { 'xhttp-opts': { path: params.xhttp_path, host: params.reality_sni, mode: params.xhttp_mode } }
      : {}),
    tls: true,
    udp: true,
    ...(effectiveFlow(params) ? { flow: effectiveFlow(params) } : {}),
    servername: params.reality_sni,
    'client-fingerprint': params.xray_fingerprint,
    'reality-opts': {
      'public-key': toXrayKey(server.server_public_key),
      'short-id': params.reality_short_ids[0] ?? '',
    },
  };
}

function buildSingboxOutbound(server, client, tag) {
  const params = vlessParamsFromRow(server);
  if (server.via_cdn) {
    const cdn = cdnEndpoint(server);
    return {
      type: 'vless',
      tag,
      server: cdn.host,
      server_port: cdn.port,
      uuid: client.client_uuid,
      tls: {
        enabled: true,
        server_name: cdn.domain,
        alpn: ['h2', 'http/1.1'],
        utls: { enabled: true, fingerprint: params.xray_fingerprint },
      },
      transport: {
        type: 'http',
        host: [cdn.domain],
        path: params.xhttp_path,
      },
    };
  }
  const flow = effectiveFlow(params);
  return {
    type: 'vless',
    tag,
    server: server.host,
    server_port: server.awg_port,
    uuid: client.client_uuid,
    ...(flow ? { flow } : {}),
    tls: {
      enabled: true,
      server_name: params.reality_sni,
      utls: { enabled: true, fingerprint: params.xray_fingerprint },
      reality: {
        enabled: true,
        public_key: toXrayKey(server.server_public_key),
        short_id: params.reality_short_ids[0] ?? '',
      },
    },
    ...(params.xray_transport === 'xhttp'
      ? { transport: { type: 'http', host: [params.reality_sni], path: params.xhttp_path } }
      : {}),
  };
}

export function register(ctx) {
  const { router, db, asyncHandler, HttpError } = ctx;

  function httpError(status, message) {
    return typeof HttpError === 'function' ? new HttpError(status, message) : Object.assign(new Error(message), { status });
  }

  function loadLocalServer(serverId) {
    const id = Number(serverId);
    if (!Number.isInteger(id) || id <= 0) throw httpError(400, 'Некорректный id сервера');
    const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
    if (!server || server.remote_panel_id !== null) throw httpError(404, 'Сервер не найден');
    return server;
  }

  async function checkCandidatesOnServer(serverId, domains) {
    const server = loadLocalServer(serverId);
    const checkScript = buildCandidatesScript(domains);
    const run = async () => {
      const credentials = ctx.ssh.getCredentials(server);
      const result = await ctx.ssh.executeCommand(credentials, `sh -c ${shellQuote(checkScript)}`, {
        timeoutMs: 30000,
        maxOutputBytes: 64 * 1024,
      });
      if (result.code !== 0 && !result.stdout.includes('ERR_NO_')) {
        throw httpError(500, 'Не удалось выполнить проверку кандидатов на сервере');
      }
      if (result.stdout.includes('ERR_NO_CURL')) throw httpError(400, 'На сервере не установлен curl');
      if (result.stdout.includes('ERR_NO_HTTP2')) throw httpError(400, 'Установленный на сервере curl не поддерживает HTTP/2');
      return parseCandidatesStdout(result.stdout, domains);
    };
    return typeof ctx.ssh.runExclusive === 'function' ? ctx.ssh.runExclusive(server.id, run) : run();
  }

  async function pickRealityTargets(opts = {}) {
    const input = typeof opts === 'number' ? { serverId: opts } : (opts || {});
    const extraDomain = input.extraDomain ?? input.domain;
    let domains;
    try {
      domains = normalizeDomains(input.domains, extraDomain);
    } catch (err) {
      throw httpError(400, err instanceof Error ? err.message : String(err));
    }

    const serverId = input.serverId ?? input.server_id ?? input.server?.id ?? null;
    const candidates = serverId
      ? await checkCandidatesOnServer(serverId, domains)
      : await Promise.all(domains.map((domain) => testRealityTargetDirect(domain, 443)));
    const best = chooseBestCandidate(candidates);
    return {
      source: serverId ? 'server' : 'panel',
      server_id: serverId ? Number(serverId) : null,
      candidates,
      selected: best ? best.domain : null,
      best,
      reality_sni: best ? best.domain : null,
      reality_dest: best ? `${best.domain}:443` : null,
    };
  }

  const provider = {
    // Контракт Plugin SDK v3
    getDeployScript: () => DEPLOY_SCRIPT,
    getDefaultRealityTargets: () => DEFAULT_REALITY_TARGETS.slice(),
    testRealityTarget: (domain, port) => testRealityTargetDirect(domain, port),
    pickRealityTargets,

    // Расширение провайдера: параметры, ключи, серверный config.json и клиентские URI/прокси VLESS.
    constants: {
      XRAY_API_PORT,
      XRAY_INBOUND_TAG,
      XRAY_CDN_INBOUND_TAG,
      XRAY_IMAGE,
      XRAY_CONTAINER,
      XRAY_CONF_DIR,
      XRAY_CONF_PATH,
      DEFAULT_VLESS_PORT,
      VLESS_FLOWS: VLESS_FLOWS.slice(),
      VLESS_TRANSPORTS: VLESS_TRANSPORTS.slice(),
      XHTTP_MODES: XHTTP_MODES.slice(),
      VLESS_FINGERPRINTS: VLESS_FINGERPRINTS.slice(),
    },
    generateUuid,
    generateKeyPair,
    generateShortId,
    generateXhttpPath,
    generateVlessParams,
    paramsFromRow: vlessParamsFromRow,
    vlessParamsFromRow,
    vlessParamsToColumns,
    validateVlessParams,
    effectiveFlow,
    toXrayKey,
    cdnReady,
    cdnEndpoint,
    generateServerConfig: (server, clients) => generateServerConfig(server, clients, ctx.decryptSecret),
    buildVlessLink,
    buildVlessCdnLink,
    buildMihomoProxy,
    buildMihomoCdnProxy,
    buildSingboxOutbound,
  };

  if (typeof ctx.registerProtocolProvider === 'function') {
    ctx.registerProtocolProvider('vless', provider);
  }

  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT id AS serverId, name
      FROM servers
      WHERE protocol = 'vless' AND remote_panel_id IS NULL AND status != 'uninstalled'
      ORDER BY id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => server?.protocol === 'vless' && server?.status && server.status !== 'uninstalled' ? ['VLESS Reality'] : []);
  }

  router.get('/nodes', asyncHandler(async (_req, res) => {
    const nodes = db.prepare(`
      SELECT id, name, host, awg_port AS port, status, reality_sni, xray_transport,
             cdn_enabled, cdn_domain, last_error, remote_panel_id
      FROM servers
      WHERE protocol = 'vless'
      ORDER BY id ASC
    `).all();
    res.json({
      plugin: ctx.pluginId,
      version: ctx.version,
      nodes,
    });
  }));

  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-03',
      version: ctx.version,
      clients: VLESS_CLIENTS,
    });
  });

  router.get('/reality-targets', (_req, res) => {
    res.json({
      updated_at: '2026-12-03',
      targets: DEFAULT_REALITY_TARGETS.slice(),
    });
  });

  router.post('/reality-targets/test', asyncHandler(async (req, res) => {
    const domain = normalizeDnsDomain(req.body?.domain);
    if (!domain) throw httpError(400, 'Укажите корректное доменное имя (без http://, IP и порта)');
    let port;
    try {
      port = validPort(req.body?.port, 443);
    } catch (err) {
      throw httpError(400, err instanceof Error ? err.message : String(err));
    }
    res.json(await testRealityTargetDirect(domain, port));
  }));

  router.post('/reality-targets/pick', asyncHandler(async (req, res) => {
    const body = req.body || {};
    const result = await pickRealityTargets({
      serverId: body.serverId ?? body.server_id,
      domain: body.domain,
      domains: body.domains,
    });
    res.json(result);
  }));
}
