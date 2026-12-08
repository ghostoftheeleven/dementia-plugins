/**
 * AmneziaWG — самодостаточный серверный ESM-модуль плагина для Dementia Panel Runtime v3.
 * Монтируется на /api/p/amneziawg, поставляет deploy-скрипт AmneziaWG через
 * ctx.registerProtocolProvider('awg'), генераторы подписок singbox (Hiddify), бейджи нод,
 * блокировку удаления при наличии развёрнутых AWG-нод и справочник клиентов.
 */

// Полный текст server/src/scripts/deploy-awg.sh эталонной панели; строки объединяются строго LF.
const DEPLOY_AWG_SCRIPT = [
  "#!/bin/bash",
  "set -euo pipefail",
  "",
  "# ==============================================================================",
  "# Dementia Panel - AmneziaWG Remote Deployment Script",
  "#",
  "# Скрипт передаётся панелью через stdin (не сохраняется на диск) с переменными:",
  "#   AWG_PORT      - UDP-порт AmneziaWG",
  "#   AWG_NETWORK   - адрес сети туннеля (для NAT), например 10.8.0.0/24",
  "#   AWG_CONF_B64  - полный awg0.conf (интерфейс + пиры) в base64",
  "#   AWG_IMAGE     - Docker-образ AmneziaWG",
  "#   PANEL_IP      - IP панели (исключается из блокировок fail2ban)",
  "#   REPLACE_CONTAINER_ID - полный Docker ID проверенного ранее подключённого контейнера",
  "# ==============================================================================",
  "",
  "export DEBIAN_FRONTEND=noninteractive",
  "umask 077",
  "",
  ": \"${AWG_PORT:?AWG_PORT не задан}\"",
  ": \"${AWG_NETWORK:?AWG_NETWORK не задан}\"",
  ": \"${AWG_CONF_B64:?AWG_CONF_B64 не задан}\"",
  "",
  "CONTAINER_NAME=\"amnezia-awg\"",
  "IMAGE_NAME=\"${AWG_IMAGE:-amneziavpn/amneziawg-go:latest}\"",
  "PANEL_IP=\"${PANEL_IP:-}\"",
  "AWG_DIR=\"/opt/amnezia/awg\"",
  "REPLACE_CONTAINER_ID=\"${REPLACE_CONTAINER_ID:-}\"",
  "",
  "echo \"[1/7] Проверка системных требований и окружения...\"",
  "if [ \"$EUID\" -ne 0 ]; then",
  "  echo \"Ошибка: скрипт должен выполняться с правами root (sudo)!\"",
  "  exit 1",
  "fi",
  "",
  "# Удаляем только проверенные ID: за время загрузки образа контейнер с этим именем мог смениться (инвариант 26).",
  "if [ -n \"$REPLACE_CONTAINER_ID\" ] && ! [[ \"$REPLACE_CONTAINER_ID\" =~ ^[a-f0-9]{64}$ ]]; then",
  "  echo \"Ошибка: неверный ID заменяемого контейнера.\" >&2",
  "  exit 1",
  "fi",
  "CURRENT_ID=\"\"",
  "if command -v docker >/dev/null 2>&1; then",
  "  CURRENT_ID=\"$(docker container inspect -f '{{.Id}}' \"$CONTAINER_NAME\" 2>/dev/null || true)\"",
  "fi",
  "if [ -n \"$CURRENT_ID\" ] && [ \"$CURRENT_ID\" != \"$REPLACE_CONTAINER_ID\" ]; then",
  "  MOUNT_SRC=\"$(docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/opt/amnezia/awg\"}}{{.Source}}{{end}}{{end}}' \"$CURRENT_ID\" 2>/dev/null || true)\"",
  "  if [ ! -f \"$AWG_DIR/demension.env\" ] || [ \"$MOUNT_SRC\" != \"$AWG_DIR\" ]; then",
  "    echo \"Ошибка: контейнер $CONTAINER_NAME уже существует, но не похож на контейнер панели (нет метки $AWG_DIR/demension.env\"",
  "    echo \"и/или монтирования $AWG_DIR) — это может быть контейнер приложения AmneziaVPN с чужими клиентами внутри.\"",
  "    echo \"Установка отменена до любых изменений. Подключите сервер сканированием или разберитесь с контейнером вручную.\"",
  "    exit 1",
  "  fi",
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
  "  echo \"Ошибка: архитектура $ARCH не поддерживается — образ $IMAGE_NAME собран только для amd64.\"",
  "  exit 1",
  "fi",
  "",
  "echo \"[2/7] Проверка и установка Docker...\"",
  "if ! command -v docker >/dev/null 2>&1; then",
  "  echo \"Docker не найден. Запуск автоматической установки Docker...\"",
  "  if [ \"$PM\" = \"apt\" ]; then",
  "    apt-get update -y </dev/null",
  "    apt-get install -y ca-certificates curl gnupg </dev/null",
  "    install -m 0755 -d /etc/apt/keyrings",
  "    OS_ID=$(. /etc/os-release && echo \"$ID\")",
  "    OS_CODENAME=$(. /etc/os-release && echo \"${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}\")",
  "    # Производные дистрибутивы (Mint, Pop!_OS и т.п.) используют репозиторий родительского",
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
  "    # get.docker.com не поддерживает AlmaLinux — подключаем репозиторий Docker CE для EL",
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
  "echo \"[3/7] Настройка сетевого стека ядра (sysctl)...\"",
  "mkdir -p /etc/sysctl.d",
  "cat > /etc/sysctl.d/99-amneziawg.conf <<EOF",
  "net.ipv4.ip_forward = 1",
  "net.ipv4.conf.all.src_valid_mark = 1",
  "EOF",
  "chmod 644 /etc/sysctl.d/99-amneziawg.conf",
  "sysctl -p /etc/sysctl.d/99-amneziawg.conf >/dev/null 2>&1 || true",
  "",
  "echo \"[4/7] Загрузка официального образа AmneziaWG...\"",
  "# Без таймаута зависший реестр держит pull дольше SSH-сессии панели, и процесс остаётся бесхозным на ноде",
  "if command -v timeout >/dev/null 2>&1; then",
  "  timeout -s TERM -k 30 1080 docker pull \"$IMAGE_NAME\"",
  "else",
  "  docker pull \"$IMAGE_NAME\"",
  "fi",
  "",
  "echo \"[5/7] Подготовка конфигурации AmneziaWG...\"",
  "mkdir -p \"$AWG_DIR\"",
  "chmod 700 \"$AWG_DIR\"",
  "echo \"$AWG_CONF_B64\" | base64 -d > \"$AWG_DIR/awg0.conf.new\"",
  "mv -f \"$AWG_DIR/awg0.conf.new\" \"$AWG_DIR/awg0.conf\"",
  "printf 'AWG_NETWORK=%s\\nAWG_PORT=%s\\n' \"$AWG_NETWORK\" \"$AWG_PORT\" > \"$AWG_DIR/demension.env\"",
  "# Устаревшие файлы ключей от предыдущих версий панели",
  "rm -f \"$AWG_DIR\"/wireguard_*.key",
  "",
  "# Скрипт запуска внутри контейнера (POSIX sh: образ может не содержать bash).",
  "# Правила iptables добавляются идемпотентно, чтобы не дублироваться при перезапусках.",
  "cat > \"$AWG_DIR/start.sh\" <<'EOF'",
  "#!/bin/sh",
  "set -e",
  ". /opt/amnezia/awg/demension.env",
  "",
  "rule() {",
  "  table=\"$1\"; shift",
  "  iptables -t \"$table\" -C \"$@\" 2>/dev/null || iptables -t \"$table\" -A \"$@\"",
  "}",
  "",
  "awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null || true",
  "awg-quick up /opt/amnezia/awg/awg0.conf",
  "",
  "rule filter INPUT -i awg0 -j ACCEPT",
  "rule filter FORWARD -i awg0 -j ACCEPT",
  "rule filter OUTPUT -o awg0 -j ACCEPT",
  "rule filter FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT",
  "rule nat POSTROUTING -s \"$AWG_NETWORK\" -j MASQUERADE",
  "",
  "echo \"AmneziaWG interface awg0 started (network $AWG_NETWORK, port $AWG_PORT).\"",
  "trap 'awg-quick down /opt/amnezia/awg/awg0.conf; exit 0' TERM INT",
  "while true; do sleep 3600 & wait $!; done",
  "EOF",
  "chmod 700 \"$AWG_DIR/start.sh\"",
  "",
  "if [ -n \"$CURRENT_ID\" ]; then",
  "  echo \"Остановка и удаление старого контейнера $CONTAINER_NAME...\"",
  "  docker rm -f \"$CURRENT_ID\" >/dev/null",
  "fi",
  "",
  "# Ранее подключённый контейнер другого имени (например, amnezia-awg2 приложения Amnezia) занимает тот же порт",
  "if [ -n \"$REPLACE_CONTAINER_ID\" ] && [ \"$REPLACE_CONTAINER_ID\" != \"$CURRENT_ID\" ]; then",
  "  echo \"Удаление ранее подключённого контейнера...\"",
  "  docker rm -f \"$REPLACE_CONTAINER_ID\" >/dev/null",
  "fi",
  "",
  "echo \"[6/7] Запуск контейнера $CONTAINER_NAME...\"",
  "docker run -d \\",
  "  --name \"$CONTAINER_NAME\" \\",
  "  --restart always \\",
  "  --cap-add=NET_ADMIN \\",
  "  --cap-add=SYS_MODULE \\",
  "  --device /dev/net/tun:/dev/net/tun \\",
  "  -p \"${AWG_PORT}:${AWG_PORT}/udp\" \\",
  "  -v /lib/modules:/lib/modules:ro \\",
  "  -v \"$AWG_DIR:$AWG_DIR\" \\",
  "  --sysctl=\"net.ipv4.conf.all.src_valid_mark=1\" \\",
  "  --sysctl=\"net.ipv4.ip_forward=1\" \\",
  "  --entrypoint \"$AWG_DIR/start.sh\" \\",
  "  \"$IMAGE_NAME\" >/dev/null",
  "",
  "# Открытие UDP-порта в активном фаерволе хоста",
  "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q \"Status: active\"; then",
  "  ufw allow \"${AWG_PORT}/udp\" >/dev/null 2>&1 || true",
  "elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then",
  "  firewall-cmd --permanent --add-port=\"${AWG_PORT}/udp\" >/dev/null 2>&1 || true",
  "  firewall-cmd --reload >/dev/null 2>&1 || true",
  "fi",
  "",
  "echo \"[7/7] Настройка защиты SSH от перебора паролей (fail2ban)...\"",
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
  "# Ожидание поднятия интерфейса",
  "for _ in 1 2 3 4 5 6 7 8 9 10; do",
  "  if docker exec \"$CONTAINER_NAME\" awg show awg0 >/dev/null 2>&1; then",
  "    echo \"=================================================================\"",
  "    echo \"🎉 УСПЕХ: AmneziaWG успешно запущен и работает!\"",
  "    echo \"=================================================================\"",
  "    echo \"---DEMENTIA_OK---\"",
  "    exit 0",
  "  fi",
  "  sleep 2",
  "done",
  "",
  "echo \"Ошибка: интерфейс awg0 не поднялся. Логи контейнера:\"",
  "docker logs --tail 30 \"$CONTAINER_NAME\" 2>&1 || true",
  "exit 1",
].join('\n') + '\n';

const HEALTH_URL = 'https://www.gstatic.com/generate_204';
const HEALTH_TOLERANCE = 50;
const SUMMARY_SERVER_COLUMNS = ['id', 'name', 'host', 'awg_port', 'status', 'awg_version', 'last_error', 'protocol'];
const NODE_SERVER_COLUMNS = [
  'id', 'name', 'host', 'awg_port', 'status', 'awg_version',
  'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4',
  'last_error', 'remote_panel_id', 'protocol',
];

const SINGBOX_EXTRA_KEYS = {
  ContentPaddingAddition: 'content_padding_addition',
  RekeyAfterTime: 'rekey_after_time',
  RekeyTimeout: 'rekey_timeout',
  RejectAfterTime: 'reject_after_time',
  KeepaliveTimeout: 'keepalive_timeout',
  MaxHandshakeAttempts: 'max_handshake_attempts',
  RandomTrailers: 'random_trailers',
  DisableCookies: 'disable_cookies',
};

const AWG_CLIENTS = [
  {
    name: 'Incy',
    url: 'https://incy.cc',
    platforms: ['ios', 'android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (или JSON)',
    awg3: 'да (3.0 и 3.1)',
    note: 'Универсальный клиент для всех платформ (включая Android TV / Apple TV): понимает смешанные подписки AmneziaWG + VLESS и оформление.',
  },
  {
    name: 'Hiddify',
    url: 'https://hiddify.com',
    platforms: ['android', 'ios', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат Hiddify / sing-box определяется сам) или ?format=singbox',
    awg3: 'да (в свежем Hiddify / hiddify-sing-box v5)',
    note: 'Получает от плагина AmneziaWG профиль sing-box JSON (endpoints type: awg + VLESS Reality).',
  },
  {
    name: 'FlClash / FlClashX',
    url: 'https://github.com/chen08209/FlClash',
    platforms: ['android', 'windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Verge Rev',
    url: 'https://github.com/clash-verge-rev/clash-verge-rev',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Party (Mihomo Party)',
    url: 'https://github.com/mihomo-party-org/clash-party',
    platforms: ['windows', 'macos', 'linux'],
    mode: 'subscription',
    link: 'Основная ссылка (формат mihomo определяется сам) или ссылка mihomo',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
  {
    name: 'Clash Meta for Android',
    url: 'https://github.com/MetaCubeX/ClashMetaForAndroid',
    platforms: ['android'],
    mode: 'subscription',
    link: 'Ссылка mihomo (?format=clash)',
    awg3: 'с ядром mihomo 1.19.30 и новее',
  },
];

function cleanSingboxTag(name) {
  const probeSegmentRe = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}\s*[✅❌⏳]\s*)+$/u;
  const parts = String(name || '')
    .split(' · ')
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && !probeSegmentRe.test(part));
  return parts.join(' · ') || String(name || '').trim();
}

function buildHiddifySingbox(ctx, { entries, mtu, auto }) {
  const { paramsFromRow, buildSingboxOutbound } = ctx.helpers;
  const used = new Set(['proxy', 'auto', 'direct']);
  const endpoints = [];
  const vlessOutbounds = [];
  const tags = [];

  for (const { name, server, client } of entries) {
    const cleanName = cleanSingboxTag(name);
    let tag = cleanName;
    for (let i = 2; used.has(tag); i++) tag = `${cleanName} ${i}`;
    used.add(tag);
    tags.push(tag);

    if (server.protocol === 'vless') {
      vlessOutbounds.push(buildSingboxOutbound(server, client, tag));
      continue;
    }

    const p = paramsFromRow(server);
    const psk = client.preshared_key || server.preshared_key;
    const peer = {
      address: server.host,
      port: server.awg_port,
      public_key: server.server_public_key,
      ...(psk ? { preshared_key: psk } : {}),
      allowed_ips: ['0.0.0.0/0', '::/0'],
      persistent_keepalive_interval: 25,
    };
    const awg = {
      jc: p.jc,
      jmin: p.jmin,
      jmax: p.jmax,
      s1: p.s1,
      s2: p.s2,
      ...(p.s3 !== null ? { s3: p.s3 } : {}),
      ...(p.s4 !== null ? { s4: p.s4 } : {}),
      h1: String(p.h1),
      h2: String(p.h2),
      h3: String(p.h3),
      h4: String(p.h4),
    };
    for (const key of ['i1', 'i2', 'i3', 'i4', 'i5']) if (p[key]) awg[key] = p[key];
    if (p.header_protection_key) {
      const hpk = String(p.header_protection_key).trim();
      if (/^[0-9a-f]{64}$/i.test(hpk)) {
        awg.header_protection_key = hpk.toLowerCase();
      } else {
        const hex = Buffer.from(hpk, 'base64').toString('hex');
        if (hex.length === 64) awg.header_protection_key = hex;
      }
    }
    for (const [key, value] of Object.entries(p.extra_params || {})) {
      const sbKey = SINGBOX_EXTRA_KEYS[key];
      if (!sbKey) continue;
      if (sbKey === 'random_trailers' || sbKey === 'disable_cookies') {
        awg[sbKey] = /^(on|true)$/i.test(value);
      } else {
        awg[sbKey] = /^\d+$/.test(value) ? Number(value) : value;
      }
    }
    endpoints.push({
      type: 'awg',
      tag,
      mtu,
      mtu_discovery: false,
      address: [`${client.client_ip}/32`],
      private_key: client.client_private_key,
      awg,
      peers: [peer],
    });
  }

  const selector = auto && tags.length > 1
    ? { type: 'selector', tag: 'proxy', outbounds: ['auto', ...tags] }
    : { type: 'selector', tag: 'proxy', outbounds: tags.length ? tags : ['direct'] };
  const autoGroup = auto && tags.length > 1
    ? [{ type: 'urltest', tag: 'auto', outbounds: tags, url: HEALTH_URL, interval: '3m', idle_timeout: '30m', tolerance: HEALTH_TOLERANCE }]
    : [];

  return {
    contentType: 'application/json; charset=utf-8',
    ext: 'json',
    // Если в профиле только AmneziaWG-ноды (без IPv6), подсказываем Hiddify не тратить время на VerifyIPv6
    ...(endpoints.length > 0 && vlessOutbounds.length === 0 ? { headers: { 'ipv6-mode': 'ipv4_only' } } : {}),
    body: JSON.stringify(
      {
        ...(endpoints.length > 0 ? { endpoints } : {}),
        outbounds: [selector, ...autoGroup, ...vlessOutbounds, { type: 'direct', tag: 'direct' }],
      },
      null,
      2,
    ),
  };
}

export function register(ctx) {
  const { router, db, asyncHandler } = ctx;

  function tableColumns(table) {
    try {
      return new Set(db.prepare(`PRAGMA table_info(${table})`).all().map((row) => row.name));
    } catch {
      return new Set();
    }
  }

  function missingCoreColumns(requirements) {
    const missing = [];
    for (const [table, expectedColumns] of Object.entries(requirements)) {
      const actual = tableColumns(table);
      for (const column of expectedColumns) {
        if (!actual.has(column)) missing.push(`${table}.${column}`);
      }
    }
    return missing;
  }

  function schemaDegradation(missing, error = null) {
    return {
      schema_compatible: false,
      missing_core_columns: missing,
      warning: `Схема БД ядра отличается от ожидаемой${missing.length ? `: отсутствуют ${missing.join(', ')}` : ''}. Раздел AmneziaWG временно работает в безопасном degraded-режиме.`,
      ...(error ? { schema_error: String(error?.message || error) } : {}),
    };
  }

  // Регистрируем внешний генератор sing-box JSON (Hiddify) — теперь обновляется только через плагин!
  if (typeof ctx.registerSubscriptionFormatter === 'function') {
    ctx.registerSubscriptionFormatter('singbox', (input) => buildHiddifySingbox(ctx, input));
  }

  // Провайдер протокола awg: поставляет панели deploy-скрипт AmneziaWG (вынесен из ядра)
  if (typeof ctx.registerProtocolProvider === 'function') {
    ctx.registerProtocolProvider('awg', { getDeployScript: () => DEPLOY_AWG_SCRIPT });
  }

  // Нельзя удалить плагин, пока в панели есть развёрнутые AmneziaWG-ноды
  if (typeof ctx.registerUninstallBlocker === 'function') {
    ctx.registerUninstallBlocker(() => db.prepare(`
      SELECT id AS serverId, name
      FROM servers
      WHERE (protocol IS NULL OR protocol = 'awg')
        AND remote_panel_id IS NULL
        AND status != 'uninstalled'
      ORDER BY id ASC
    `).all().map((row) => ({ serverId: row.serverId, name: row.name })));
  }

  if (typeof ctx.registerNodeBadges === 'function') {
    ctx.registerNodeBadges((server) => (server?.protocol || 'awg') === 'awg' && server?.status && server.status !== 'uninstalled' ? ['AmneziaWG'] : []);
  }

  // Сводка по AmneziaWG-нодам, подписчикам и мостам
  router.get('/summary', asyncHandler(async (_req, res) => {
    const missing = missingCoreColumns({
      servers: SUMMARY_SERVER_COLUMNS,
      subscribers: ['id'],
      bridges: ['id'],
    });
    if (missing.length > 0) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        subscribers_count: null,
        bridges_count: null,
        ...schemaDegradation(missing),
      });
      return;
    }
    try {
      const nodes = db.prepare(`
        SELECT id, name, host, awg_port, status, awg_version, last_error
        FROM servers
        WHERE protocol IS NULL OR protocol = 'awg'
        ORDER BY id ASC
      `).all();
      const subscribersCount = db.prepare('SELECT COUNT(*) AS cnt FROM subscribers').get()?.cnt ?? 0;
      const bridgesCount = db.prepare('SELECT COUNT(*) AS cnt FROM bridges').get()?.cnt ?? 0;
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes,
        subscribers_count: subscribersCount,
        bridges_count: bridgesCount,
        schema_compatible: true,
      });
    } catch (error) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        subscribers_count: null,
        bridges_count: null,
        ...schemaDegradation([], error),
      });
    }
  }));

  // Список AmneziaWG-нод с параметрами обфускации для клиентского экрана
  router.get('/nodes', asyncHandler(async (_req, res) => {
    const missing = missingCoreColumns({ servers: NODE_SERVER_COLUMNS });
    if (missing.length > 0) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        ...schemaDegradation(missing),
      });
      return;
    }
    try {
      const nodes = db.prepare(`
        SELECT id, name, host, awg_port AS port, status, awg_version,
               jc, jmin, jmax, s1, s2, s3, s4, h1, h2, h3, h4,
               last_error, remote_panel_id
        FROM servers
        WHERE protocol IS NULL OR protocol = 'awg'
        ORDER BY id ASC
      `).all();
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes,
        schema_compatible: true,
      });
    } catch (error) {
      res.json({
        plugin: ctx.pluginId,
        version: ctx.version,
        nodes: [],
        ...schemaDegradation([], error),
      });
    }
  }));

  // Актуальный справочник клиентов подписок AmneziaWG (обновляется прямо из dementia-plugins)
  router.get('/clients-guide', (_req, res) => {
    res.json({
      updated_at: '2026-12-03',
      version: ctx.version,
      clients: AWG_CLIENTS,
    });
  });
}
